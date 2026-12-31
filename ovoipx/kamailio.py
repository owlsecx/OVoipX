

from __future__ import annotations
from .deps import Dict, List, Optional, Path, Tuple, re
from .rules import finding
from .secrets import AuditContext, mask, read_text, weak_secret_reason

# ═══════════════════════════════════════════════════════════════
# KAMAILIO / OPENSIPS ANALYZER (with #!define / #!ifdef support)
# ═══════════════════════════════════════════════════════════════

def kam_preprocess(text: str) -> Tuple[List[Tuple[int, str]], Dict[str, str]]:
    """Evaluate #!define/#!ifdef/#!ifndef/#!else/#!endif; strip comments.
    Returns active (line_no, code) pairs and the define table."""
    defines: Dict[str, str] = {}
    active: List[Tuple[int, str]] = []
    stack: List[Tuple[bool, bool]] = []  # (parent_active, this_branch_active)
    in_block = False

    def enabled() -> bool:
        return all(b for _p, b in stack)
    for ln, raw in enumerate(text.splitlines(), 1):
        s = raw.strip()
        d = re.match(r"^(?:#!|!!)(\w+)\s*(.*)$", s)
        if d:
            kw, rest = d.group(1).lower(), d.group(2).strip()
            if kw in ("ifdef", "ifndef"):
                name = rest.split()[0] if rest else ""
                cond = (name in defines) if kw == "ifdef" else (name not in defines)
                stack.append((enabled(), cond))
            elif kw == "else" and stack:
                par, cond = stack.pop()
                stack.append((par, not cond))
            elif kw == "endif" and stack:
                stack.pop()
            elif kw in ("define", "subst", "substdef") and enabled():
                parts = rest.split(None, 1)
                if parts:
                    defines[parts[0]] = parts[1] if len(parts) > 1 else ""
            elif kw == "trydef" and enabled():
                parts = rest.split(None, 1)
                if parts and parts[0] not in defines:
                    defines[parts[0]] = parts[1] if len(parts) > 1 else ""
            elif kw == "undef" and enabled():
                defines.pop(rest.split()[0] if rest else "", None)
            continue
        if not enabled():
            continue
        line = raw
        if in_block:
            if "*/" in line:
                line = line.split("*/", 1)[1]; in_block = False
            else:
                continue
        while "/*" in line:
            before, after = line.split("/*", 1)
            if "*/" in after:
                line = before + after.split("*/", 1)[1]
            else:
                line = before; in_block = True
                break
        out = []
        q = ""
        for i, ch in enumerate(line):
            if q:
                out.append(ch)
                if ch == q and (i == 0 or line[i - 1] != "\\"):
                    q = ""
                continue
            if ch in "\"'":
                q = ch; out.append(ch); continue
            if ch == "#" or (ch == "/" and line[i + 1:i + 2] == "/"):
                break
            out.append(ch)
        code = "".join(out).strip()
        if code:
            active.append((ln, code))
    return active, defines

def _kam_find(active: List[Tuple[int, str]], pattern: str) -> Optional[Tuple[int, str]]:
    rx = re.compile(pattern, re.I)
    for ln, code in active:
        if rx.search(code):
            return ln, code
    return None

def audit_kamailio_file(path: Path, ctx: AuditContext) -> None:
    text = read_text(path)
    if text is None:
        ctx.errors.append(f"cannot read {path}")
        return
    plat = "opensips" if re.search(r"(?i)opensips|proto_udp\.so|\bmi_fifo\b", text) else "kamailio"
    ctx.note_file(path, plat)
    p = str(path)
    active, defines = kam_preprocess(text)
    code = "\n".join(c for _l, c in active)
    modules = {m.lower() for m in re.findall(r"loadmodule\s+\"?(?:[\w/]*/)?(\w+)(?:\.so)?\"?", code, re.I)}
    first_line = active[0][0] if active else 1

    def add(rid: str, line: int, ev: str, detail: str = "") -> None:
        ctx.add(finding(rid, p, line, ev, detail, platform=plat))
    if "pike" not in modules:
        add("KAM-001", first_line, "loadmodule \"pike.so\" absent")
    elif not re.search(r"pike_check_req\s*\(", code):
        add("KAM-001", first_line, "pike loaded but pike_check_req() never called")
    if not (modules & {"ratelimit", "pipelimit", "htable", "userblacklist", "fraud_detection"}):
        add("KAM-002", first_line, "no ratelimit/pipelimit/htable module")
    auth_fn = re.compile(r"(www_authorize|www_authenticate|auth_check|pv_www_authenticate|"
                         r"proxy_authorize|proxy_authenticate|pv_proxy_authenticate|"
                         r"auth_challenge|www_challenge|proxy_challenge)\s*\(", re.I)
    has_auth = bool(auth_fn.search(code))
    save = _kam_find(active, r"\bsave\s*\(\s*\"location\"")
    if save and not has_auth:
        add("KAM-003", save[0], save[1][:80], "registrar save() with no auth call")
    tls_on = bool(modules & {"tls", "proto_tls", "tls_mgm", "tls_openssl", "tls_wolfssl"}) \
        or bool(re.search(r"listen\s*=\s*tls:", code, re.I))
    et = _kam_find(active, r"^\s*(enable_tls|disable_tls)\s*=")
    if et:
        val = et[1].split("=", 1)[1].strip().lower()
        if (et[1].lower().startswith("enable_tls") and val in ("no", "0", "false")) or \
           (et[1].lower().startswith("disable_tls") and val in ("yes", "1", "true")):
            tls_on = False
    if not tls_on:
        add("KAM-004", et[0] if et else first_line, et[1] if et else "no TLS module / listener")
    trust = re.search(r"(allow_source_address|allow_trusted|check_source_address|ds_is_from_list|"
                      r"check_address|is_from_gw)\s*\(", code, re.I)
    relay = _kam_find(active, r"\b(t_relay|forward|route\s*\(\s*RELAY)")
    if relay and not has_auth and not trust:
        add("KAM-005", relay[0], relay[1][:80])
    if "sanity" not in modules or "maxfwd" not in modules:
        missing = [m for m in ("sanity", "maxfwd") if m not in modules]
        add("KAM-006", first_line, f"missing modules: {','.join(missing)}")
    ss = _kam_find(active, r"^\s*server_signature\s*=\s*(yes|1|on)")
    sw = _kam_find(active, r"^\s*sip_warning\s*=\s*(yes|1|on)")
    if ss:
        add("KAM-007", ss[0], ss[1])
    if sw:
        add("KAM-007", sw[0], sw[1])
    if not ss and not _kam_find(active, r"^\s*server_(signature|header)\s*="):
        add("KAM-007", first_line, "server_signature not disabled (default yes)")
    mgmt = modules & {"xhttp", "xhttp_rpc", "mi_http", "httpd", "mi_xmlrpc", "xmlrpc"}
    if mgmt:
        guarded = re.search(r"(\$si\s*(==|=~)|allow_source_address|\$Rp\s*==|check_address)", code)
        if not guarded:
            ln = _kam_find(active, r"loadmodule.*(" + "|".join(mgmt) + ")")
            add("KAM-008", ln[0] if ln else first_line, f"modules: {','.join(sorted(mgmt))}")
    for ln, c in active:
        m = re.search(r"(mysql|postgres|db_mysql)?://(kamailiorw|opensipsrw|kamailioro|opensips|kamailio)"
                      r":(kamailiorw|opensipsrw|kamailioro|opensips|kamailio|ro|rw)@", c, re.I)
        if m:
            add("KAM-009", ln, f"db url user={m.group(2)} password={mask(m.group(3))}")
    for k, v in defines.items():
        m = re.search(r"://(\w+):([^@\"]+)@", v)
        if m and (m.group(2).lower() in ("kamailiorw", "opensipsrw") or weak_secret_reason(m.group(2), m.group(1))):
            ln = next((i for i, l in enumerate(text.splitlines(), 1) if k in l and "define" in l), 1)
            add("KAM-009", ln, f"#!define {k} user={m.group(1)} password={mask(m.group(2))}")
    if not re.search(r"(?i)(friendly-scanner|sipvicious|sipcli|sip-scan|VaxSIPUserAgent|pplsip)", code):
        add("KAM-010", first_line, "no $ua scanner filter")
    dbg = _kam_find(active, r"^\s*debug\s*=\s*(\d+)")
    if dbg:
        lvl = int(re.search(r"(\d+)", dbg[1].split("=", 1)[1]).group(1))
        if lvl >= 3:
            add("KAM-011", dbg[0], dbg[1])
    ll = _kam_find(active, r"^\s*log_level\s*=\s*(\d+)")
    if ll and int(re.search(r"(\d+)", ll[1].split("=", 1)[1]).group(1)) >= 4:
        add("KAM-011", ll[0], ll[1])
