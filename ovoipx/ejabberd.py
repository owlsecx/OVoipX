

from __future__ import annotations
from .deps import Any, Dict, List, Optional, Path, Tuple, re
from .rules import finding
from .secrets import AuditContext, _is_loopback, read_text

# ═══════════════════════════════════════════════════════════════
# EJABBERD ANALYZER (ejabberd.yml — built-in YAML subset parser)
# ═══════════════════════════════════════════════════════════════

class YNode:
    """Value wrapper keeping the source line number."""
    __slots__ = ("v", "line")

    def __init__(self, v: Any, line: int) -> None:
        self.v = v
        self.line = line

    def __repr__(self) -> str:
        return f"YNode({self.v!r}@{self.line})"

def _y_scalar(s: str) -> Any:
    s = s.strip()
    if not s:
        return None
    if (s[0] == s[-1]) and s[0] in "\"'" and len(s) >= 2:
        return s[1:-1]
    low = s.lower()
    if low in ("true", "yes", "on"):
        return True
    if low in ("false", "no", "off"):
        return False
    if low in ("null", "~"):
        return None
    if re.fullmatch(r"-?\d+", s):
        return int(s)
    if s.startswith("[") and s.endswith("]"):
        return [_y_scalar(x) for x in _split_flow(s[1:-1])]
    if s.startswith("{") and s.endswith("}"):
        d: Dict[str, Any] = {}
        for part in _split_flow(s[1:-1]):
            if ":" in part:
                k, v = part.split(":", 1)
                d[k.strip().strip("\"'")] = _y_scalar(v)
        return d
    return s

def _split_flow(s: str) -> List[str]:
    parts, cur, depth, q = [], "", 0, ""
    for ch in s:
        if q:
            cur += ch
            if ch == q:
                q = ""
            continue
        if ch in "\"'":
            q = ch
        elif ch in "[{":
            depth += 1
        elif ch in "]}":
            depth -= 1
        if ch == "," and depth == 0:
            parts.append(cur.strip()); cur = ""
            continue
        cur += ch
    if cur.strip():
        parts.append(cur.strip())
    return parts

def _y_strip_comment(line: str) -> str:
    q = ""
    for i, ch in enumerate(line):
        if q:
            if ch == q:
                q = ""
            continue
        if ch in "\"'":
            q = ch
        elif ch == "#" and (i == 0 or line[i - 1] in " \t"):
            return line[:i].rstrip()
    return line.rstrip()

def parse_yaml(text: str) -> Any:
    """Parse the block-style YAML subset used by ejabberd.yml into YNode trees."""
    toks: List[Tuple[int, str, int]] = []
    for ln, raw in enumerate(text.splitlines(), 1):
        if raw.strip() in ("---", "..."):
            continue
        s = _y_strip_comment(raw)
        if not s.strip():
            continue
        toks.append((len(s) - len(s.lstrip(" ")), s.strip(), ln))
    pos = [0]

    def parse_block(indent: int) -> Any:
        if pos[0] >= len(toks):
            return None
        ind, s, ln = toks[pos[0]]
        if s.startswith("- ") or s == "-":
            return parse_list(ind)
        return parse_map(ind)

    def parse_list(indent: int) -> YNode:
        items: List[Any] = []
        start = toks[pos[0]][2]
        while pos[0] < len(toks):
            ind, s, ln = toks[pos[0]]
            if ind != indent or not (s.startswith("- ") or s == "-"):
                break
            rest = s[1:].strip()
            if not rest:
                pos[0] += 1
                items.append(parse_block(toks[pos[0]][0]) if pos[0] < len(toks) and toks[pos[0]][0] > indent else YNode(None, ln))
                continue
            m = re.match(r"^(\"[^\"]*\"|'[^']*'|[^:\[{]+?):(\s+|$)(.*)$", rest)
            if m:
                # list item that is a mapping: rewrite token as map at deeper indent
                sub_indent = indent + 2
                toks[pos[0]] = (sub_indent, rest, ln)
                items.append(parse_map(sub_indent))
            else:
                items.append(YNode(_y_scalar(rest), ln))
                pos[0] += 1
        return YNode(items, start)

    def parse_map(indent: int) -> YNode:
        d: Dict[str, YNode] = {}
        start = toks[pos[0]][2] if pos[0] < len(toks) else 0
        while pos[0] < len(toks):
            ind, s, ln = toks[pos[0]]
            if ind < indent:
                break
            if ind > indent:
                pos[0] += 1
                continue
            if s.startswith("- "):
                break
            m = re.match(r"^(\"[^\"]*\"|'[^']*'|[^:]+?):(\s+|$)(.*)$", s)
            if not m:
                pos[0] += 1
                continue
            key = m.group(1).strip().strip("\"'")
            val = m.group(3).strip()
            pos[0] += 1
            if val and val not in ("|", ">"):
                d[key] = YNode(_y_scalar(val), ln)
            else:
                if pos[0] < len(toks) and (toks[pos[0]][0] > indent or
                                           (toks[pos[0]][0] == indent and toks[pos[0]][1].startswith("- "))):
                    child = parse_block(toks[pos[0]][0])
                    d[key] = child if isinstance(child, YNode) else YNode(child, ln)
                    if isinstance(d[key], YNode):
                        d[key].line = ln
                else:
                    d[key] = YNode(None, ln)
        return YNode(d, start)
    if not toks:
        return YNode({}, 0)
    return parse_block(toks[0][0])

def yplain(n: Any) -> Any:
    """Convert a YNode tree to plain python values."""
    if isinstance(n, YNode):
        return yplain(n.v)
    if isinstance(n, dict):
        return {k: yplain(v) for k, v in n.items()}
    if isinstance(n, list):
        return [yplain(v) for v in n]
    return n

def ychild(n: Any, *keys: str) -> Optional[YNode]:
    cur = n
    for k in keys:
        if not isinstance(cur, YNode) or not isinstance(cur.v, dict) or k not in cur.v:
            return None
        cur = cur.v[k]
    return cur if isinstance(cur, YNode) else None

def _rule_allows_all(rules: Any, name: str) -> bool:
    """access_rules: name: - allow: all   (or `allow` shorthand / acl 'all')."""
    r = (rules or {}).get(name) if isinstance(rules, dict) else None
    if r is None:
        return False
    entries = r if isinstance(r, list) else [r]
    for e in entries:
        if e == "allow" or e == "all":
            return True
        if isinstance(e, dict):
            if "allow" not in e:
                continue
            a = e.get("allow")
            if a in ("all", True, None) or (isinstance(a, list) and "all" in a):
                return True
            if isinstance(a, dict) and (a.get("ip") in ("0.0.0.0/0", "::/0")):
                return True
        if isinstance(e, str) and e.lower() == "allow: all":
            return True
    return False

def audit_ejabberd_file(path: Path, ctx: AuditContext) -> None:
    text = read_text(path)
    if text is None:
        ctx.errors.append(f"cannot read {path}")
        return
    ctx.note_file(path, "ejabberd")
    p = str(path)
    root = parse_yaml(text)
    plain = yplain(root) or {}
    if not isinstance(plain, dict):
        ctx.errors.append(f"{path}: top level is not a mapping")
        return
    rules = plain.get("access_rules") or {}
    listen = ychild(root, "listen")
    if listen and isinstance(listen.v, list):
        for item in listen.v:
            d = yplain(item) or {}
            if not isinstance(d, dict):
                continue
            mod = str(d.get("module", ""))
            ln = item.line if isinstance(item, YNode) else 0
            ip = str(d.get("ip", "::"))
            if mod == "ejabberd_c2s":
                if d.get("starttls_required") is not True and d.get("tls") is not True:
                    ctx.add(finding("XMPP-E-002", p, ln,
                                    f"ejabberd_c2s port {d.get('port')} starttls_required="
                                    f"{d.get('starttls_required', '(unset)')}"))
            if mod == "ejabberd_http":
                handlers = d.get("request_handlers") or {}
                admin = isinstance(handlers, dict) and any("admin" in str(k) for k in handlers)
                if admin and d.get("tls") is not True and not _is_loopback(ip):
                    ctx.add(finding("XMPP-E-005", p, ln,
                                    f"ejabberd_http port {d.get('port')} ip={ip} /admin tls=false"))
    mods = plain.get("modules") or {}
    mreg = mods.get("mod_register") if isinstance(mods, dict) else None
    if isinstance(mods, dict) and "mod_register" in mods:
        mr = mreg if isinstance(mreg, dict) else {}
        node = ychild(root, "modules", "mod_register")
        ln = node.line if node else 0
        acc = mr.get("access", "register")
        ipacc = mr.get("ip_access")
        open_reg = (acc == "all") or _rule_allows_all(rules, str(acc)) or \
            (ipacc == "all") or (acc == "register" and "register" not in rules)
        if open_reg:
            ctx.add(finding("XMPP-E-001", p, ln, f"mod_register access={acc} ip_access={ipacc}"))
            if mr.get("captcha_protected") is not True and \
                    str(plain.get("registration_timeout", "")).lower() == "infinity":
                ctx.add(finding("XMPP-E-008", p, ln,
                                "captcha_protected unset, registration_timeout: infinity"))
    acl = plain.get("acl") or {}
    admin = acl.get("admin") if isinstance(acl, dict) else None
    anode = ychild(root, "acl", "admin")
    if isinstance(admin, dict):
        bad = None
        for k in ("user_regexp", "user_glob", "server", "server_regexp", "server_glob"):
            if k in admin:
                bad = f"acl.admin.{k}={admin[k]}"
        if bad:
            ctx.add(finding("XMPP-E-003", p, anode.line if anode else 0, bad))
    if _rule_allows_all(rules, "configure"):
        n = ychild(root, "access_rules", "configure")
        ctx.add(finding("XMPP-E-003", p, n.line if n else 0, "access_rules.configure allows all"))
    apf = plain.get("auth_password_format")
    n = ychild(root, "auth_password_format")
    if apf is None or str(apf).lower() == "plain":
        ctx.add(finding("XMPP-E-004", p, n.line if n else 1,
                        f"auth_password_format={apf if apf else '(unset → plain)'}"))
    s2s = plain.get("s2s_use_starttls")
    n = ychild(root, "s2s_use_starttls")
    if s2s is None or s2s is False or str(s2s).lower() in ("optional", "false"):
        ctx.add(finding("XMPP-E-006", p, n.line if n else 1,
                        f"s2s_use_starttls={s2s if s2s is not None else '(unset → false)'}"))
    api = plain.get("api_permissions") or {}
    if isinstance(api, dict):
        for name, spec in api.items():
            if not isinstance(spec, dict):
                continue
            if str(spec.get("from")) == "ejabberd_ctl":
                continue                    # only the local command, not the network
            who = spec.get("who")
            whos = who if isinstance(who, list) else [who]
            n = ychild(root, "api_permissions", name)
            for w in whos:
                if w == "all" or (isinstance(w, dict) and str(w.get("ip", "")) in ("0.0.0.0/0", "::/0")):
                    ctx.add(finding("XMPP-E-007", p, n.line if n else 0,
                                    f"api_permissions['{name}'].who={w} what={spec.get('what')}"))
                    break
    for k in ("password", "sql_password", "ldap_password"):
        n = ychild(root, k)
        if n is not None and isinstance(n.v, str):
            user = str(plain.get("sql_username", plain.get("ldap_rootdn", k)))
            ctx.secret(n.v, user, p, n.line, k, "ejabberd")
