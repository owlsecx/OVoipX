

from __future__ import annotations
from .presence import path_exists, path_is_dir, path_is_file
from .deps import Any, Dict, List, Optional, Path, Set, Tuple, os, re, time
from .asterisk_checks import audit_asterisk_dir
from .config import CONFIG
from .constants import __version__
from .ejabberd import audit_ejabberd_file
from .finding_model import SEVERITIES, _SEV_RANK, sev_at_least
from .freeswitch import audit_freeswitch_dir
from .kamailio import audit_kamailio_file
from .prosody import audit_prosody_file
from .scoring import compute_score
from .secrets import AuditContext, read_text
from .ui import stamp

# ═══════════════════════════════════════════════════════════════
# DISCOVERY & ORCHESTRATION
# ═══════════════════════════════════════════════════════════════

_AST_MARKERS = ("sip.conf", "pjsip.conf", "extensions.conf", "manager.conf", "ari.conf")
_FS_MARKERS = ("vars.xml", "freeswitch.xml")
_KAM_NAMES = ("kamailio.cfg", "opensips.cfg", "kamailio-local.cfg")
_PROSODY_NAMES = ("prosody.cfg.lua",)
_EJ_NAMES = ("ejabberd.yml", "ejabberd.yaml")

SYSTEM_PATHS: List[Tuple[str, str]] = [
    ("asterisk", "/etc/asterisk"),
    ("freeswitch", "/etc/freeswitch"),
    ("freeswitch", "/usr/local/freeswitch/conf"),
    ("freeswitch", "/opt/freeswitch/conf"),
    ("kamailio", "/etc/kamailio/kamailio.cfg"),
    ("kamailio", "/usr/local/etc/kamailio/kamailio.cfg"),
    ("kamailio", "/etc/opensips/opensips.cfg"),
    ("kamailio", "/usr/local/etc/opensips/opensips.cfg"),
    ("xmpp", "/etc/prosody/prosody.cfg.lua"),
    ("xmpp", "/etc/ejabberd/ejabberd.yml"),
    ("xmpp", "/opt/ejabberd/conf/ejabberd.yml"),
]

Target = Tuple[str, str]   # (kind, path) kind ∈ asterisk|freeswitch|kamailio|xmpp

def discover(root: str, max_depth: Optional[int] = None) -> List[Target]:
    """Walk a directory tree and classify VoIP/XMPP configuration sets."""
    base = Path(root).expanduser()
    depth_lim = int(max_depth if max_depth is not None else CONFIG.get("max_depth", 8))
    found: List[Target] = []
    if path_is_file(base):
        k = classify_file(base)
        return [(k, str(base))] if k else []
    if not path_is_dir(base):
        return []
    base_depth = len(base.resolve().parts)
    for dirpath, dirnames, filenames in os.walk(base):
        dp = Path(dirpath)
        depth = len(dp.resolve().parts) - base_depth
        if depth >= depth_lim:
            dirnames[:] = []
        dirnames[:] = [d for d in dirnames if not d.startswith(".") and d not in ("node_modules", "__pycache__")]
        names = set(filenames)
        if names & set(_AST_MARKERS):
            found.append(("asterisk", str(dp)))
        if "vars.xml" in names or ("freeswitch.xml" in names and path_is_dir(dp / "autoload_configs")):
            found.append(("freeswitch", str(dp)))
            dirnames[:] = [d for d in dirnames if d not in ("autoload_configs", "sip_profiles",
                                                             "directory", "dialplan")]
        for n in filenames:
            if n in _KAM_NAMES or (n.endswith(".cfg") and n.startswith(("kamailio", "opensips"))):
                found.append(("kamailio", str(dp / n)))
            elif n in _PROSODY_NAMES or n in _EJ_NAMES:
                found.append(("xmpp", str(dp / n)))
    seen: Set[Target] = set()
    uniq = []
    for t in found:
        if t not in seen:
            seen.add(t); uniq.append(t)
    return uniq

def classify_file(p: Path) -> Optional[str]:
    n = p.name.lower()
    if n.endswith(".lua") or n.endswith((".yml", ".yaml")):
        return "xmpp"
    if n.endswith(".cfg"):
        return "kamailio"
    if n.endswith(".conf"):
        return "asterisk"
    return None

def system_targets() -> List[Target]:
    out: List[Target] = []
    for kind, path in SYSTEM_PATHS:
        if path_exists(Path(path)):
            out.append((kind, path))
    return out

def audit_xmpp_file(path: Path, ctx: AuditContext) -> None:
    n = path.name.lower()
    if n.endswith(".lua"):
        audit_prosody_file(path, ctx)
    elif n.endswith((".yml", ".yaml")):
        audit_ejabberd_file(path, ctx)
    else:
        txt = read_text(path) or ""
        if re.search(r"^\s*(VirtualHost|modules_enabled)\b", txt, re.M):
            audit_prosody_file(path, ctx)
        else:
            audit_ejabberd_file(path, ctx)

def audit_targets(targets: List[Target]) -> Dict[str, Any]:
    ctx = AuditContext()
    t0 = time.time()
    for kind, path in targets:
        p = Path(path).expanduser()
        try:
            if kind == "asterisk":
                if path_is_file(p):
                    p = p.parent
                if not path_is_dir(p):
                    ctx.errors.append(f"not a directory: {p}"); continue
                audit_asterisk_dir(p, ctx)
            elif kind == "freeswitch":
                if not path_is_dir(p):
                    ctx.errors.append(f"not a directory: {p}"); continue
                audit_freeswitch_dir(p, ctx)
            elif kind == "kamailio":
                if not path_is_file(p):
                    ctx.errors.append(f"not a file: {p}"); continue
                audit_kamailio_file(p, ctx)
            elif kind == "xmpp":
                if not path_is_file(p):
                    ctx.errors.append(f"not a file: {p}"); continue
                audit_xmpp_file(p, ctx)
        except Exception as e:  # keep the audit going on malformed input
            ctx.errors.append(f"{kind} {p}: {type(e).__name__}: {e}")
    ctx.finalize()
    ctx.findings.sort(key=lambda f: (-_SEV_RANK[f["severity"]], f["platform"], f["file"], f["line"]))
    score, grade = compute_score(ctx.findings)
    return {
        "tool": "OVoipX", "version": __version__, "generated": stamp(),
        "targets": [{"kind": k, "path": v} for k, v in targets],
        "files": ctx.files, "platforms": sorted(ctx.platforms),
        "findings": ctx.findings, "errors": ctx.errors,
        "score": score, "grade": grade, "elapsed": round(time.time() - t0, 3),
        "counts": {s: sum(1 for f in ctx.findings if f["severity"] == s) for s in SEVERITIES},
    }

def filter_report(rep: Dict[str, Any], min_sev: str) -> Dict[str, Any]:
    r = dict(rep)
    r["findings"] = [f for f in rep["findings"] if sev_at_least(f["severity"], min_sev)]
    r["counts"] = {s: sum(1 for f in r["findings"] if f["severity"] == s) for s in SEVERITIES}
    return r
