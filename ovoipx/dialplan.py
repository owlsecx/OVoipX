

from __future__ import annotations
from .deps import Dict, List, Optional, Path, Set, Tuple, re
from .asterisk_parser import parse_asterisk
from .rules import finding
from .secrets import AuditContext, _falsy

# ═══════════════════════════════════════════════════════════════
# ASTERISK — DIALPLAN MODEL
# ═══════════════════════════════════════════════════════════════

_UNTRUSTED_CTX_NAMES = {"default", "from-external", "from-trunk", "from-pstn", "public",
                        "incoming", "inbound", "from-sip-external", "unauthenticated",
                        "from-anonymous", "guest", "anonymous", "from-did"}

_OUTBOUND_TECH = re.compile(
    r"(?i)(?:PJSIP|SIP|IAX2|DAHDI|Local|Motif|Skinny|ooh323|H323)/[^,)]*\$\{EXTEN")

class Exten:
    def __init__(self, context: str, pattern: str, prio: str, app: str, args: str,
                 path: str, line: int) -> None:
        self.context = context
        self.pattern = pattern
        self.prio = prio
        self.app = app
        self.args = args
        self.path = path
        self.line = line

class Dialplan:
    def __init__(self) -> None:
        self.contexts: Dict[str, List[Exten]] = {}
        self.includes: Dict[str, List[Tuple[str, int]]] = {}
        self.general: Dict[str, Tuple[str, int]] = {}
        self.path = ""

_EXT_RE = re.compile(r"^\s*([^,]+),\s*([^,]+),\s*([A-Za-z_][A-Za-z0-9_]*)\s*(?:\((.*)\))?\s*$")

def parse_dialplan(path: Path) -> Dialplan:
    dp = Dialplan()
    dp.path = str(path)
    conf = parse_asterisk(path)
    for sec in conf.sections:
        name = sec.name
        if name.lower() in ("general", "globals"):
            for k, v, ln in sec.items:
                dp.general[k] = (v, ln)
            continue
        dp.contexts.setdefault(name, [])
        dp.includes.setdefault(name, [])
        last_pat = ""
        for k, v, ln in sec.items:
            if k == "include":
                dp.includes[name].append((v.split(",")[0].strip(), ln))
            elif k in ("exten", "same"):
                body = v
                if k == "same":
                    body = f"{last_pat},{v}"
                m = _EXT_RE.match(body)
                if not m:
                    continue
                pat = m.group(1).strip()
                if "(" in pat and not pat.startswith("_"):
                    pat = pat.split("(")[0]
                last_pat = pat
                dp.contexts[name].append(Exten(name, pat, m.group(2).strip(),
                                               m.group(3), m.group(4) or "", sec.path, ln))
    return dp

def _is_wide_pattern(pat: str) -> bool:
    p = pat.strip()
    if not p.startswith("_"):
        return False
    body = p[1:]
    return body.endswith(".") or body.endswith("!") or body in (".", "!")

def _is_trunk_dial(e: Exten) -> bool:
    if e.app.lower() not in ("dial", "queue", "followme"):
        return False
    a = e.args
    if re.search(r"(?i)\$\{[A-Z_]*TRUNK[A-Z_]*\}", a) or re.search(r"(?i)\$\{OUT_?\d*\}", a):
        return True
    m = _OUTBOUND_TECH.search(a)
    if not m:
        return False
    seg = m.group(0)
    if seg.upper().startswith(("DAHDI", "IAX2")):
        return True
    if "@" in a.split(",")[0]:
        return True
    tech_parts = a.split(",")[0].split("/")
    return len(tech_parts) >= 3

def outbound_contexts(dp: Dialplan) -> Dict[str, Exten]:
    out: Dict[str, Exten] = {}
    for ctx, exts in dp.contexts.items():
        for e in exts:
            if _is_trunk_dial(e):
                out.setdefault(ctx, e)
    return out

def reach_path(dp: Dialplan, start: str, targets: Set[str]) -> Optional[List[str]]:
    """BFS over include => edges; return context chain reaching a target."""
    if start not in dp.contexts and start not in dp.includes:
        return None
    queue: List[List[str]] = [[start]]
    seen: Set[str] = {start}
    while queue:
        chain = queue.pop(0)
        c = chain[-1]
        if c in targets:
            return chain
        for inc, _ln in dp.includes.get(c, []):
            if inc not in seen:
                seen.add(inc)
                queue.append(chain + [inc])
    return None

_INJECT_VARS = re.compile(
    r"(?i)\$\{(CALLERID|CALLERIDNAME|CALLERIDNUM|CONNECTEDLINE|EXTEN|SIP_HEADER|PJSIP_HEADER|"
    r"SIPDOMAIN|SIPURI|RDNIS|DNID|CHANNEL\(useragent\)|CHANNEL\(peerip\)|CDR\(|URIDECODE|"
    r"MESSAGE\(|ARG\d)")

def _injected(args: str) -> Optional[str]:
    cleaned = re.sub(r"(?i)\$\{FILTER\([^)]*\)\}", "", args)
    cleaned = re.sub(r"(?i)\$\{FILTER\([^,]*,\$\{[^}]*\}\)\}", "", cleaned)
    m = _INJECT_VARS.search(cleaned)
    return m.group(0) if m else None

def check_dialplan(dp: Dialplan, ctx: AuditContext, untrusted_extra: Set[str]) -> None:
    ctx.note_file(dp.path, "asterisk")
    wp = dp.general.get("writeprotect")
    if wp and _falsy(wp[0]):
        ctx.add(finding("AST-DP-005", dp.path, wp[1], "writeprotect=no"))
    out_ctx = outbound_contexts(dp)
    targets = set(out_ctx)
    untrusted = {c for c in dp.contexts if c.lower() in _UNTRUSTED_CTX_NAMES} | \
                {c for c in untrusted_extra if c in dp.contexts}
    for u in sorted(untrusted):
        chain = reach_path(dp, u, targets)
        if chain:
            e = out_ctx[chain[-1]]
            ctx.add(finding("AST-DP-001", e.path, e.line,
                            f"[{' → '.join(chain)}] exten {e.pattern} {e.app}({e.args[:60]})",
                            f"untrusted context '{u}' reaches trunk dial"))
    for cname, exts in dp.contexts.items():
        for e in exts:
            al = e.app.lower()
            if al in ("system", "trysystem") or re.search(r"(?i)\$\{SHELL\(", e.args):
                v = _injected(e.args)
                if v:
                    ctx.add(finding("AST-DP-002", e.path, e.line,
                                    f"[{cname}] {e.app}(…{v}…)",
                                    "caller-controlled variable reaches a shell"))
            if al in ("set", "execif", "gotoif", "noop") and re.search(r"(?i)\$\{SHELL\(", e.args):
                v = _injected(e.args)
                if v:
                    ctx.add(finding("AST-DP-002", e.path, e.line,
                                    f"[{cname}] SHELL(…{v}…)", "SHELL() function with caller data"))
            if _is_trunk_dial(e):
                if _is_wide_pattern(e.pattern) and "${EXTEN" in e.args.upper():
                    ctx.add(finding("AST-DP-003", e.path, e.line,
                                    f"[{cname}] exten => {e.pattern} → {e.app}({e.args[:50]})"))
                opts = e.args.split(",")[2] if len(e.args.split(",")) > 2 else ""
                if not re.search(r"L\(|S\(", opts):
                    ctx.add(finding("AST-DP-008", e.path, e.line,
                                    f"[{cname}] {e.app}({e.args[:50]})"))
            if e.pattern.strip() in ("_.",) and e.prio.strip() == "1":
                ctx.add(finding("AST-DP-004", e.path, e.line, f"[{cname}] exten => _."))
            if al == "agi" and re.match(r"(?i)\s*agi://(?!127\.|localhost|\[::1\])", e.args):
                ctx.add(finding("AST-DP-006", e.path, e.line, f"[{cname}] AGI({e.args[:50]})"))
            if al == "disa" and re.match(r"(?i)\s*no-password", e.args):
                ctx.add(finding("AST-DP-007", e.path, e.line, f"[{cname}] DISA({e.args[:40]})"))
