

from __future__ import annotations
from .presence import path_is_file
from .deps import Path, Set, re
from .asterisk_parser import AstConf, AstSection, parse_asterisk
from .dialplan import check_dialplan, parse_dialplan
from .rules import finding
from .secrets import AuditContext, _falsy, _is_loopback, _truthy

# ═══════════════════════════════════════════════════════════════
# ASTERISK — CHAN_SIP / PJSIP / AMI / HTTP / ARI ANALYZERS
# ═══════════════════════════════════════════════════════════════

_SIP_PEER_TYPES = ("friend", "peer", "user")

def check_sip_conf(conf: AstConf, ctx: AuditContext) -> Set[str]:
    """Analyse chan_sip; return the set of contexts reachable by guests."""
    p = str(conf.path)
    ctx.note_file(p, "asterisk")
    guest_ctx: Set[str] = set()
    gen = conf.first("general") or AstSection("general", p, 0)
    g_allowguest = conf.get(gen, "allowguest")
    allowguest = True if g_allowguest is None else _truthy(g_allowguest[0])
    g_context = conf.getv(gen, "context", "default")
    if allowguest:
        line = g_allowguest[1] if g_allowguest else gen.line
        ev = "allowguest=yes" if g_allowguest else "allowguest not set (default yes)"
        ctx.add(finding("AST-SIP-001", p, line, ev, f"guests land in context '{g_context}'"))
        guest_ctx.add(g_context)
    aar = conf.get(gen, "alwaysauthreject")
    if aar is not None and _falsy(aar[0]):
        ctx.add(finding("AST-SIP-002", p, aar[1], "alwaysauthreject=no"))
    acp = conf.get(gen, "autocreatepeer")
    if acp is not None and _truthy(acp[0]):
        ctx.add(finding("AST-SIP-008", p, acp[1], f"autocreatepeer={acp[0]}"))
        guest_ctx.add(g_context)
    ua = conf.get(gen, "useragent")
    if ua is None or re.search(r"(?i)asterisk", ua[0]):
        ctx.add(finding("AST-SIP-009", p, ua[1] if ua else gen.line,
                        f"useragent={ua[0] if ua else '(default Asterisk PBX)'}"))
    gctx = conf.get(gen, "context")
    if gctx is not None and gctx[0].strip().lower() == "default":
        ctx.add(finding("AST-SIP-007", p, gctx[1], "[general] context=default"))
    tls_on = _truthy(conf.getv(gen, "tlsenable", "no"))
    g_transport = conf.getv(gen, "transport", "udp").lower()
    peers = [s for s in conf.real_sections()
             if s.name.lower() != "general" and conf.getv(s, "type").lower() in _SIP_PEER_TYPES]
    peer_tls = any("tls" in conf.getv(s, "transport", g_transport).lower() for s in peers)
    if not tls_on or not (peer_tls or "tls" in g_transport):
        ctx.add(finding("AST-SIP-004", p, gen.line,
                        f"tlsenable={'yes' if tls_on else 'no'} transport={g_transport}"))
    g_enc = conf.getv(gen, "encryption", "no")
    for s in peers:
        name = s.name
        sec = conf.get(s, "secret")
        if sec:
            uname = conf.getv(s, "defaultuser", "") or conf.getv(s, "username", "") or name
            ctx.secret(sec[0], uname, p, sec[1], f"[{name}] secret", "asterisk")
            if uname != name:
                ctx.secret(sec[0], name, p, sec[1], f"[{name}] secret", "asterisk")
        permits = conf.getall(s, "permit")
        denies = conf.getall(s, "deny")
        if not permits and not denies and not conf.get(s, "acl"):
            ctx.add(finding("AST-SIP-003", p, s.line, f"[{name}] no permit/deny"))
        ins = conf.get(s, "insecure")
        if ins and "invite" in ins[0].lower():
            ctx.add(finding("AST-SIP-006", p, ins[1], f"[{name}] insecure={ins[0]}"))
            guest_ctx.add(conf.getv(s, "context", g_context))
        enc = conf.getv(s, "encryption", g_enc)
        if not _truthy(enc):
            ctx.add(finding("AST-SIP-005", p, s.line, f"[{name}] encryption={enc or 'no'}"))
        pc = conf.get(s, "context")
        if pc and pc[0].strip().lower() == "default":
            ctx.add(finding("AST-SIP-007", p, pc[1], f"[{name}] context=default"))
    return guest_ctx

def check_pjsip_conf(conf: AstConf, ctx: AuditContext) -> Set[str]:
    p = str(conf.path)
    ctx.note_file(p, "asterisk")
    guest_ctx: Set[str] = set()
    secs = conf.real_sections()
    typ = lambda s: conf.getv(s, "type").lower()
    transports = [s for s in secs if typ(s) == "transport"]
    endpoints = [s for s in secs if typ(s) == "endpoint"]
    auths = {s.name: s for s in secs if typ(s) == "auth"}
    identifies = [s for s in secs if typ(s) == "identify"]
    acls = [s for s in secs if typ(s) == "acl"]
    globals_ = [s for s in secs if typ(s) == "global"]
    aors = {s.name: s for s in secs if typ(s) == "aor"}
    if transports and not any(conf.getv(t, "protocol", "udp").lower() in ("tls", "wss")
                              for t in transports):
        protos = ",".join(sorted({conf.getv(t, "protocol", "udp") for t in transports}))
        ctx.add(finding("AST-PJ-003", p, transports[0].line, f"transport protocols: {protos}"))
    identified = set()
    for i in identifies:
        identified.add(conf.getv(i, "endpoint"))
    has_ep_acl = False
    for e in endpoints:
        name = e.name
        a = conf.get(e, "auth") or conf.get(e, "inbound_auth")
        if name.lower() == "anonymous":
            ctx.add(finding("AST-PJ-002", p, e.line, "[anonymous] type=endpoint",
                            f"context={conf.getv(e, 'context', 'default')}"))
            guest_ctx.add(conf.getv(e, "context", "default"))
        elif not a and name not in identified:
            ctx.add(finding("AST-PJ-001", p, e.line, f"[{name}] no auth= / identify"))
            guest_ctx.add(conf.getv(e, "context", "default"))
        me = conf.get(e, "media_encryption")
        if me is None or me[0].strip().lower() == "no":
            ctx.add(finding("AST-PJ-004", p, me[1] if me else e.line,
                            f"[{name}] media_encryption={me[0] if me else '(unset → no)'}"))
        if conf.get(e, "acl") or conf.get(e, "permit") or conf.get(e, "contact_acl") \
                or conf.get(e, "contact_permit"):
            has_ep_acl = True
        ec = conf.get(e, "context")
        if ec and ec[0].strip().lower() == "default":
            ctx.add(finding("AST-SIP-007", p, ec[1], f"[{name}] context=default"))
        aor_name = (conf.getv(e, "aors") or name).split(",")[0].strip()
        aor = aors.get(aor_name)
        if aor is not None:
            mc = conf.get(aor, "max_contacts")
            if mc and mc[0].strip().isdigit() and int(mc[0]) > 5:
                ctx.add(finding("AST-PJ-007", p, mc[1], f"[{aor_name}] max_contacts={mc[0]}"))
    for an, a_sec in auths.items():
        pw = conf.get(a_sec, "password")
        if pw and conf.getv(a_sec, "auth_type", "userpass").lower() in ("userpass", "digest"):
            user = conf.getv(a_sec, "username", an)
            ctx.secret(pw[0], user, p, pw[1], f"[{an}] password", "asterisk")
    if endpoints and not acls and not has_ep_acl:
        ctx.add(finding("AST-PJ-005", p, endpoints[0].line, "no type=acl / endpoint ACL"))
    for g in globals_:
        auo = conf.get(g, "allow_unauthenticated_options")
        if auo and _truthy(auo[0]):
            ctx.add(finding("AST-PJ-006", p, auo[1], "allow_unauthenticated_options=yes"))
        ua = conf.get(g, "user_agent")
        if ua is None or re.search(r"(?i)asterisk", ua[0]):
            ctx.add(finding("AST-SIP-009", p, ua[1] if ua else g.line,
                            f"user_agent={ua[0] if ua else '(default Asterisk PBX)'}"))
    return guest_ctx

_DANGEROUS_AMI = ("all", "system", "command", "originate", "config")

def check_manager_conf(conf: AstConf, ctx: AuditContext) -> None:
    p = str(conf.path)
    ctx.note_file(p, "asterisk")
    gen = conf.first("general")
    if gen is None:
        return
    if not _truthy(conf.getv(gen, "enabled", "no")):
        return
    bind = conf.get(gen, "bindaddr")
    baddr = bind[0] if bind else "0.0.0.0"
    exposed = not _is_loopback(baddr)
    if exposed:
        ctx.add(finding("AST-AMI-001", p, bind[1] if bind else gen.line,
                        f"enabled=yes bindaddr={baddr}{'' if bind else ' (default)'}"))
        if not _truthy(conf.getv(gen, "tlsenable", "no")):
            ctx.add(finding("AST-AMI-005", p, gen.line, "tlsenable=no"))
    web = conf.get(gen, "webenabled")
    if web and _truthy(web[0]):
        ctx.add(finding("AST-AMI-004", p, web[1], "webenabled=yes"))
    for s in conf.real_sections():
        if s.name.lower() == "general":
            continue
        sec = conf.get(s, "secret")
        if sec:
            ctx.secret(sec[0], s.name, p, sec[1], f"AMI [{s.name}] secret", "asterisk")
        permits = conf.getall(s, "permit")
        denies = conf.getall(s, "deny")
        if not permits and not denies and not conf.get(s, "acl"):
            ctx.add(finding("AST-AMI-002", p, s.line, f"[{s.name}] no permit/deny"))
        for pv, pl in permits:
            if re.match(r"^\s*0\.0\.0\.0(/0(\.0\.0\.0)?)?\s*$", pv):
                ctx.add(finding("AST-AMI-006", p, pl, f"[{s.name}] permit={pv}"))
        for key in ("write", "read"):
            for wv, wl in conf.getall(s, key):
                classes = {c.strip().lower() for c in wv.split(",")}
                bad = sorted(classes & set(_DANGEROUS_AMI))
                if bad and key == "write":
                    ctx.add(finding("AST-AMI-003", p, wl, f"[{s.name}] write={wv}",
                                    f"dangerous classes: {','.join(bad)}"))

def check_http_conf(conf: AstConf, ctx: AuditContext) -> None:
    p = str(conf.path)
    ctx.note_file(p, "asterisk")
    gen = conf.first("general")
    if gen is None or not _truthy(conf.getv(gen, "enabled", "no")):
        return
    bind = conf.getv(gen, "bindaddr", "127.0.0.1")
    if not _is_loopback(bind) and not _truthy(conf.getv(gen, "tlsenable", "no")):
        ctx.add(finding("AST-HTTP-001", p, gen.line, f"enabled=yes bindaddr={bind} tlsenable=no"))

def check_ari_conf(conf: AstConf, ctx: AuditContext) -> None:
    p = str(conf.path)
    ctx.note_file(p, "asterisk")
    gen = conf.first("general")
    if gen is not None:
        if not _truthy(conf.getv(gen, "enabled", "yes")):
            return
        ao = conf.get(gen, "allowed_origins")
        if ao and "*" in ao[0]:
            ctx.add(finding("AST-HTTP-003", p, ao[1], f"allowed_origins={ao[0]}"))
    for s in conf.real_sections():
        if conf.getv(s, "type").lower() != "user":
            continue
        pw = conf.get(s, "password")
        fmt = conf.getv(s, "password_format", "plain").lower()
        if pw and fmt == "plain":
            ctx.add(finding("AST-HTTP-002", p, pw[1], f"[{s.name}] password_format=plain"))
            ctx.secret(pw[0], s.name, p, pw[1], f"ARI [{s.name}] password", "asterisk")

def audit_asterisk_dir(d: Path, ctx: AuditContext) -> None:
    guests: Set[str] = set()
    sip = d / "sip.conf"
    if path_is_file(sip):
        guests |= check_sip_conf(parse_asterisk(sip), ctx)
    pj = d / "pjsip.conf"
    if path_is_file(pj):
        guests |= check_pjsip_conf(parse_asterisk(pj), ctx)
    ext = d / "extensions.conf"
    if path_is_file(ext):
        check_dialplan(parse_dialplan(ext), ctx, guests)
    for name, fn in (("manager.conf", check_manager_conf), ("http.conf", check_http_conf),
                     ("ari.conf", check_ari_conf)):
        f = d / name
        if path_is_file(f):
            fn(parse_asterisk(f), ctx)
    ctx.platforms.add("asterisk")
