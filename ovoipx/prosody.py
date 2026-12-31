

from __future__ import annotations
from .deps import Any, Dict, List, Path, Tuple, re
from .rules import finding
from .secrets import AuditContext, _is_loopback, _is_wildcard_addr, read_text

# ═══════════════════════════════════════════════════════════════
# PROSODY ANALYZER (prosody.cfg.lua — minimal Lua assignment parser)
# ═══════════════════════════════════════════════════════════════

def _strip_lua_comments(text: str) -> str:
    """Remove -- comments and --[[ ]] blocks, keeping line structure."""
    text = re.sub(r"--\[(=*)\[.*?\]\1\]", lambda m: re.sub(r"[^\n]", " ", m.group(0)), text, flags=re.S)
    out_lines = []
    for line in text.splitlines():
        q = ""
        buf = []
        i = 0
        while i < len(line):
            ch = line[i]
            if q:
                buf.append(ch)
                if ch == "\\" and i + 1 < len(line):
                    buf.append(line[i + 1]); i += 2; continue
                if ch == q:
                    q = ""
                i += 1
                continue
            if ch in "\"'":
                q = ch
            elif ch == "-" and line[i + 1:i + 2] == "-":
                break
            buf.append(ch)
            i += 1
        out_lines.append("".join(buf))
    return "\n".join(out_lines)

def lua_value(raw: str) -> Any:
    v = raw.strip().rstrip(";").strip()
    if v in ("true", "false"):
        return v == "true"
    if v == "nil":
        return None
    if re.fullmatch(r"-?\d+(\.\d+)?", v):
        return float(v) if "." in v else int(v)
    if len(v) >= 2 and v[0] in "\"'" and v[-1] == v[0]:
        return v[1:-1]
    if v.startswith("{"):
        inner = v[1:-1] if v.endswith("}") else v[1:]
        items: List[Any] = []
        table: Dict[str, Any] = {}
        depth = 0
        cur = ""
        parts: List[str] = []
        q = ""
        for ch in inner:
            if q:
                cur += ch
                if ch == q:
                    q = ""
                continue
            if ch in "\"'":
                q = ch; cur += ch; continue
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
            if ch in ",;" and depth == 0:
                parts.append(cur); cur = ""
            else:
                cur += ch
        if cur.strip():
            parts.append(cur)
        for part in parts:
            part = part.strip()
            if not part:
                continue
            m = re.match(r"^\[?\"?([A-Za-z_][\w\-]*)\"?\]?\s*=\s*(.+)$", part, re.S)
            if m and not part.startswith(("\"", "'")):
                table[m.group(1)] = lua_value(m.group(2))
            else:
                items.append(lua_value(part))
        if table and not items:
            return table
        if table:
            table["__list__"] = items
            return table
        return items
    return v

def parse_prosody(text: str) -> Dict[str, Dict[str, Tuple[Any, int]]]:
    """Return scope → {key: (value, line)}; scope 'global' or 'VirtualHost x'."""
    clean = _strip_lua_comments(text)
    lines = clean.splitlines()
    scopes: Dict[str, Dict[str, Tuple[Any, int]]] = {"global": {}}
    scope = "global"
    i = 0
    while i < len(lines):
        line = lines[i].strip()
        ln = i + 1
        hm = re.match(r"^(VirtualHost|Component)\s+[\"']([^\"']+)[\"']", line)
        if hm:
            scope = f"{hm.group(1)} {hm.group(2)}"
            scopes.setdefault(scope, {})
            i += 1
            continue
        am = re.match(r"^([A-Za-z_][\w]*)\s*=\s*(.*)$", line)
        if am:
            key, val = am.group(1), am.group(2)
            depth = val.count("{") - val.count("}")
            while depth > 0 and i + 1 < len(lines):
                i += 1
                nxt = lines[i]
                val += "\n" + nxt
                depth += nxt.count("{") - nxt.count("}")
            scopes[scope][key] = (lua_value(val.replace("\n", " ")), ln)
        i += 1
    return scopes

def _p_get(scopes: Dict[str, Dict[str, Tuple[Any, int]]], key: str) -> List[Tuple[str, Any, int]]:
    out = []
    for sc, kv in scopes.items():
        if key in kv:
            out.append((sc, kv[key][0], kv[key][1]))
    return out

def audit_prosody_file(path: Path, ctx: AuditContext) -> None:
    text = read_text(path)
    if text is None:
        ctx.errors.append(f"cannot read {path}")
        return
    ctx.note_file(path, "prosody")
    p = str(path)
    sc = parse_prosody(text)
    g = sc["global"]
    reg_open = False
    for scope, v, ln in _p_get(sc, "allow_registration"):
        if v is True:
            reg_open = True
            ctx.add(finding("XMPP-P-001", p, ln, f"{scope}: allow_registration = true"))
    for key, rid in (("c2s_require_encryption", "XMPP-P-002"),
                     ("s2s_require_encryption", "XMPP-P-007"),
                     ("s2s_secure_auth", "XMPP-P-003")):
        for scope, v, ln in _p_get(sc, key):
            if v is False:
                ctx.add(finding(rid, p, ln, f"{scope}: {key} = false"))
    for scope, v, ln in _p_get(sc, "allow_unencrypted_plain_auth"):
        if v is True:
            ctx.add(finding("XMPP-P-004", p, ln, f"{scope}: allow_unencrypted_plain_auth = true"))
    mods: List[Tuple[str, int]] = []
    for scope, v, ln in _p_get(sc, "modules_enabled"):
        if isinstance(v, list):
            mods.extend((str(m), ln) for m in v)
    names = {m for m, _l in mods}
    if names & {"admin_telnet", "admin_shell"}:
        ci = g.get("console_interfaces")
        ifaces = ci[0] if ci else None
        ln = next(l for m, l in mods if m in ("admin_telnet", "admin_shell"))
        if ifaces is None and "admin_telnet" in names:
            pass  # default is loopback
        if isinstance(ifaces, list) and any(_is_wildcard_addr(str(x)) or not _is_loopback(str(x)) for x in ifaces):
            ctx.add(finding("XMPP-P-005", p, ci[1], f"console_interfaces = {ifaces}"))
        elif isinstance(ifaces, str) and not _is_loopback(ifaces):
            ctx.add(finding("XMPP-P-005", p, ci[1], f"console_interfaces = {ifaces}"))
        elif "admin_telnet" in names and ifaces is None:
            ctx.add(finding("XMPP-P-005", p, ln, "mod_admin_telnet enabled (legacy telnet console)",
                            severity="low"))
    for scope, v, ln in _p_get(sc, "authentication"):
        if str(v) == "internal_plain":
            ctx.add(finding("XMPP-P-006", p, ln, f"{scope}: authentication = internal_plain"))
    for scope, v, ln in _p_get(sc, "ssl"):
        if isinstance(v, dict):
            proto = str(v.get("protocol", ""))
            if re.search(r"(?i)sslv3|sslv23|tlsv1\+|tlsv1_1|^tlsv1$", proto):
                ctx.add(finding("XMPP-P-008", p, ln, f"{scope}: ssl.protocol = {proto}"))
    for scope, v, ln in _p_get(sc, "tls_profile"):
        if str(v) in ("legacy", "old"):
            ctx.add(finding("XMPP-P-008", p, ln, f"{scope}: tls_profile = {v}"))
    if reg_open:
        thr = g.get("min_seconds_between_registrations")
        if thr is not None and isinstance(thr[0], int) and thr[0] <= 0:
            ctx.add(finding("XMPP-P-009", p, thr[1], f"min_seconds_between_registrations = {thr[0]}"))
    adm = g.get("admins")
    if adm is not None and isinstance(adm[0], list) and not adm[0]:
        ctx.add(finding("XMPP-P-010", p, adm[1], "admins = { }"))
