

from __future__ import annotations
from .presence import path_is_dir, path_is_file
from .deps import Dict, List, Path, Tuple, re
from .rules import finding
from .secrets import AuditContext, _falsy, _is_wildcard_addr, _truthy, mask, read_text, weak_secret_reason

# ═══════════════════════════════════════════════════════════════
# FREESWITCH ANALYZER (XML — tolerant regex parsing, line aware)
# ═══════════════════════════════════════════════════════════════

_XML_COMMENT = re.compile(r"<!--.*?-->", re.S)
_FS_PARAM = re.compile(r"<(param|variable)\s+name\s*=\s*\"([^\"]+)\"\s+value\s*=\s*\"([^\"]*)\"", re.I)
_FS_PRE = re.compile(r"<X-PRE-PROCESS\s+cmd\s*=\s*\"(set|exec-set|env-set)\"\s+data\s*=\s*\"([^\"]*)\"", re.I)

def _blank_comments(text: str) -> str:
    """Replace XML comments with whitespace, preserving line numbers."""
    return _XML_COMMENT.sub(lambda m: re.sub(r"[^\n]", " ", m.group(0)), text)

def _line_of(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1

def fs_params(text: str) -> List[Tuple[str, str, int]]:
    t = _blank_comments(text)
    return [(m.group(2).lower(), m.group(3), _line_of(t, m.start())) for m in _FS_PARAM.finditer(t)]

def fs_vars(text: str) -> Dict[str, Tuple[str, int]]:
    t = _blank_comments(text)
    out: Dict[str, Tuple[str, int]] = {}
    for m in _FS_PRE.finditer(t):
        data = m.group(2)
        if "=" in data:
            k, v = data.split("=", 1)
            out[k.strip()] = (v.strip(), _line_of(t, m.start()))
    return out

def _fs_expand(v: str, variables: Dict[str, Tuple[str, int]]) -> str:
    def rep(m: "re.Match[str]") -> str:
        return variables.get(m.group(1), (m.group(0), 0))[0]
    return re.sub(r"\$\$\{([^}]+)\}", rep, v)

class FsProfile:
    def __init__(self, name: str, path: str, line: int, params: Dict[str, Tuple[str, int]]) -> None:
        self.name = name
        self.path = path
        self.line = line
        self.params = params

def fs_profiles(path: Path, text: str) -> List[FsProfile]:
    t = _blank_comments(text)
    out: List[FsProfile] = []
    for m in re.finditer(r"<profile\s+name\s*=\s*\"([^\"]+)\"[^>]*>(.*?)</profile>", t, re.S | re.I):
        body = m.group(2)
        base = m.start(2)
        params: Dict[str, Tuple[str, int]] = {}
        sm = re.search(r"<settings>(.*?)</settings>", body, re.S | re.I)
        if sm:
            for pm in _FS_PARAM.finditer(sm.group(1)):
                params[pm.group(2).lower()] = (pm.group(3), _line_of(t, base + sm.start(1) + pm.start()))
        out.append(FsProfile(m.group(1), str(path), _line_of(t, m.start()), params))
    return out

def _find_fs_file(root: Path, *names: str) -> List[Path]:
    found: List[Path] = []
    for n in names:
        for cand in (root / n, root / "autoload_configs" / n, root / "conf" / n,
                     root / "conf" / "autoload_configs" / n):
            if path_is_file(cand) and cand not in found:
                found.append(cand)
    return found

def audit_freeswitch_dir(root: Path, ctx: AuditContext) -> None:
    ctx.platforms.add("freeswitch")
    variables: Dict[str, Tuple[str, int]] = {}
    vars_files = _find_fs_file(root, "vars.xml")
    for vf in vars_files:
        txt = read_text(vf) or ""
        ctx.note_file(vf, "freeswitch")
        v = fs_vars(txt)
        variables.update(v)
        dp = v.get("default_password")
        if dp:
            if dp[0].strip() == "1234":
                ctx.add(finding("FS-001", str(vf), dp[1], f"default_password={mask(dp[0])}",
                                "shipped default"))
            else:
                ctx.secret(dp[0], "default_password", vf, dp[1], "default_password", "freeswitch")
        rsm = v.get("rtp_secure_media")
        if rsm is None or not rsm[0].lower().startswith("mandatory"):
            ctx.add(finding("FS-010", str(vf), rsm[1] if rsm else 1,
                            f"rtp_secure_media={rsm[0] if rsm else '(unset)'}"))
    for ef in _find_fs_file(root, "event_socket.conf.xml"):
        txt = read_text(ef) or ""
        ctx.note_file(ef, "freeswitch")
        params = {k: (v, ln) for k, v, ln in fs_params(txt)}
        pw = params.get("password")
        if pw:
            pv = _fs_expand(pw[0], variables)
            if pv.lower() == "cluecon":
                ctx.add(finding("FS-002", str(ef), pw[1], f"password={mask(pv)}", "ClueCon default"))
            else:
                ctx.secret(pv, "esl", ef, pw[1], "event_socket password", "freeswitch")
        li = params.get("listen-ip")
        if li is None or _is_wildcard_addr(_fs_expand(li[0], variables)):
            ctx.add(finding("FS-003", str(ef), li[1] if li else 1,
                            f"listen-ip={li[0] if li else '(unset)'}"))
        if "apply-inbound-acl" not in params:
            ctx.add(finding("FS-004", str(ef), 1, "apply-inbound-acl missing"))
    profile_files: List[Path] = []
    for d in (root / "sip_profiles", root / "conf" / "sip_profiles"):
        if path_is_dir(d):
            profile_files.extend(sorted(d.rglob("*.xml")))
    for pf in profile_files:
        txt = read_text(pf) or ""
        ctx.note_file(pf, "freeswitch")
        for prof in fs_profiles(pf, txt):
            pr = prof.params
            ac = pr.get("auth-calls")
            if ac is not None and _falsy(_fs_expand(ac[0], variables)):
                ctx.add(finding("FS-005", prof.path, ac[1], f"profile {prof.name}: auth-calls={ac[0]}"))
            for k in ("accept-blind-reg", "accept-blind-auth"):
                b = pr.get(k)
                if b and _truthy(_fs_expand(b[0], variables)):
                    ctx.add(finding("FS-007", prof.path, b[1], f"profile {prof.name}: {k}=true"))
            tls = pr.get("tls")
            tls_val = _fs_expand(tls[0], variables) if tls else "false"
            if not _truthy(tls_val):
                ctx.add(finding("FS-006", prof.path, tls[1] if tls else prof.line,
                                f"profile {prof.name}: tls={tls_val}"))
            if "apply-inbound-acl" not in pr and "apply-register-acl" not in pr:
                ctx.add(finding("FS-011", prof.path, prof.line,
                                f"profile {prof.name}: no apply-inbound-acl/apply-register-acl"))
    for af in _find_fs_file(root, "acl.conf.xml"):
        txt = _blank_comments(read_text(af) or "")
        ctx.note_file(af, "freeswitch")
        for m in re.finditer(r"<list\s+name\s*=\s*\"([^\"]+)\"\s+default\s*=\s*\"allow\"", txt, re.I):
            if m.group(1).lower() in ("rfc1918.auto", "localnet.auto", "loopback.auto"):
                continue
            ctx.add(finding("FS-009", str(af), _line_of(txt, m.start()),
                            f"list {m.group(1)} default=allow"))
    for xf in _find_fs_file(root, "xml_rpc.conf.xml"):
        txt = read_text(xf) or ""
        ctx.note_file(xf, "freeswitch")
        params = {k: (v, ln) for k, v, ln in fs_params(txt)}
        user = params.get("auth-user", ("", 0))
        pw = params.get("auth-pass")
        if pw is None:
            ctx.add(finding("FS-008", str(xf), 1, "no auth-user/auth-pass"))
        else:
            pv = _fs_expand(pw[0], variables)
            if pv.lower() in ("works", "freeswitch") or weak_secret_reason(pv, user[0]):
                ctx.add(finding("FS-008", str(xf), pw[1],
                                f"auth-user={user[0]} auth-pass={mask(pv)}"))
            ctx.secret(pv, user[0] or "xmlrpc", xf, pw[1], "xml_rpc auth-pass", "freeswitch")
    dirs = [d for d in (root / "directory", root / "conf" / "directory") if path_is_dir(d)]
    for d in dirs:
        for uf in sorted(d.rglob("*.xml")):
            txt = _blank_comments(read_text(uf) or "")
            for um in re.finditer(r"<user\s+id\s*=\s*\"([^\"]+)\"[^>]*>(.*?)</user>", txt, re.S | re.I):
                uid = um.group(1)
                for pm in _FS_PARAM.finditer(um.group(2)):
                    if pm.group(2).lower() in ("password", "vm-password"):
                        ctx.note_file(uf, "freeswitch")
                        raw = pm.group(3)
                        val = _fs_expand(raw, variables)
                        ln = _line_of(txt, um.start(2) + pm.start())
                        if "$${" in raw and val == "1234":
                            ctx.add(finding("FS-001", str(uf), ln,
                                            f"user {uid} {pm.group(2)}=$${{default_password}} → {mask(val)}",
                                            "inherits default_password"))
                        elif "$${" not in raw:
                            ctx.secret(val, uid, uf, ln, f"user {uid} {pm.group(2)}", "freeswitch")
