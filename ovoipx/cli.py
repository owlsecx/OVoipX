

from __future__ import annotations
from .deps import List, Optional, Path, argparse, sys, traceback
from .config import CONFIG
from .constants import __version__, __website__
from .demo import run_demo
from .discovery import Target, audit_targets, discover, filter_report, system_targets
from .export import EXPORTERS
from .finding_model import SEVERITIES, sev_at_least
from .interactive import explain_rule, main_menu, render_rule_list
from .render import render_report
from .templates import TEMPLATES, render_template
from .ui import C, color

# ═══════════════════════════════════════════════════════════════
# CLI MODE
# ═══════════════════════════════════════════════════════════════

_EPILOG = """examples:
  OVoipX --asterisk /etc/asterisk                 audit an Asterisk config dir
  OVoipX --freeswitch /etc/freeswitch --min-severity high
  OVoipX --kamailio /etc/kamailio/kamailio.cfg --format sarif -o kam.sarif
  OVoipX --xmpp /etc/prosody/prosody.cfg.lua
  OVoipX --root /srv/backups/pbx --format md -o report.md
  OVoipX --scan --fail-on critical                 CI gate (exit 2)
  OVoipX --list-rules | OVoipX --explain AST-DP-001
  OVoipX --template pjsip.conf                     hardened baseline
  OVoipX --demo                                    self-test (exit 3 on miss)
exit codes: 0 ok, 1 error, 2 --fail-on threshold hit, 3 demo failure
"""

def _emit(text: str, out: Optional[str]) -> int:
    if out:
        try:
            p = Path(out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            print(f"[+] written {p} ({p.stat().st_size} bytes)", file=sys.stderr)
        except OSError as e:
            print(f"[ERROR] cannot write {out}: {e}", file=sys.stderr)
            return 1
    else:
        sys.stdout.write(text if text.endswith("\n") else text + "\n")
    return 0

def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="OVoipX",
        description="OVoipX — offline VoIP/RTC server configuration auditor "
                    "(Asterisk, FreeSWITCH, Kamailio/OpenSIPS, Prosody/ejabberd).",
        epilog=_EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter)
    g = ap.add_argument_group("targets")
    g.add_argument("--asterisk", metavar="DIR", action="append", default=[],
                   help="Asterisk configuration directory")
    g.add_argument("--freeswitch", metavar="DIR", action="append", default=[],
                   help="FreeSWITCH conf directory")
    g.add_argument("--kamailio", metavar="FILE", action="append", default=[],
                   help="Kamailio or OpenSIPS .cfg file")
    g.add_argument("--xmpp", metavar="FILE", action="append", default=[],
                   help="prosody.cfg.lua or ejabberd.yml")
    g.add_argument("--root", metavar="DIR", action="append", default=[],
                   help="auto-discover configs below DIR")
    g.add_argument("--scan", action="store_true", help="audit standard system install paths")
    o = ap.add_argument_group("output")
    o.add_argument("--format", choices=sorted(EXPORTERS) + ["text"], default="text",
                   help="output format (default: coloured text)")
    o.add_argument("-o", "--output", metavar="FILE", help="write report to FILE")
    o.add_argument("--min-severity", choices=SEVERITIES, default=None,
                   help="hide findings below this severity")
    o.add_argument("--fail-on", choices=SEVERITIES + ["none"], default=None,
                   help="exit 2 if any finding at/above this severity")
    o.add_argument("--score", action="store_true", help="print only score and grade")
    o.add_argument("--no-fix", action="store_true", help="omit remediation text in terminal output")
    o.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    i = ap.add_argument_group("information")
    i.add_argument("--list-rules", nargs="?", const="", metavar="PLATFORM",
                   help="list rules (optionally for one platform)")
    i.add_argument("--explain", metavar="RULE", help="explain a rule")
    i.add_argument("--template", metavar="NAME", nargs="?", const="",
                   help="print a hardened template (no NAME lists them)")
    i.add_argument("--discover", metavar="DIR", help="only list what --root would audit")
    i.add_argument("--demo", action="store_true", help="run the self-test demo")
    i.add_argument("--version", action="version",
                   version=f"OVoipX {__version__} — Professional Edition ({__website__})")
    return ap

def cli_main(argv: Optional[List[str]] = None) -> int:
    global _NO_COLOR
    ap = build_parser()
    a = ap.parse_args(argv)
    if a.no_color:
        _NO_COLOR = True
    if a.demo:
        return run_demo(verbose=True)
    if a.list_rules is not None:
        render_rule_list(a.list_rules.lower())
        return 0
    if a.explain:
        return 0 if explain_rule(a.explain) else 1
    if a.template is not None:
        if not a.template:
            for n, (k, _t) in TEMPLATES.items():
                print(f"  {n:<42} {k}")
            return 0
        name = a.template
        if name not in TEMPLATES:
            cands = [n for n in TEMPLATES if Path(n).name == name or name in n]
            if len(cands) != 1:
                print(f"[ERROR] unknown template '{name}'. Available: {', '.join(TEMPLATES)}",
                      file=sys.stderr)
                return 1
            name = cands[0]
        return _emit(render_template(name), a.output)
    if a.discover:
        for k, pth in discover(a.discover):
            print(f"{k}\t{pth}")
        return 0
    targets: List[Target] = []
    targets += [("asterisk", d) for d in a.asterisk]
    targets += [("freeswitch", d) for d in a.freeswitch]
    targets += [("kamailio", f) for f in a.kamailio]
    targets += [("xmpp", f) for f in a.xmpp]
    for r in a.root:
        if not Path(r).expanduser().exists():
            print(f"[ERROR] root not found: {r}", file=sys.stderr)
            return 1
        found = discover(r)
        if not found:
            print(f"[!] no VoIP/XMPP configuration found under {r}", file=sys.stderr)
        targets += found
    if a.scan:
        st = system_targets()
        if not st:
            print("[!] no configuration found in standard system paths", file=sys.stderr)
        targets += st
    if not targets:
        if a.root or a.scan:
            return 0
        ap.print_help()
        return 1
    for k, pth in targets:
        if not Path(pth).expanduser().exists():
            print(f"[ERROR] {k} target not found: {pth}", file=sys.stderr)
            return 1
    rep = audit_targets(targets)
    min_sev = a.min_severity or CONFIG.get("min_severity", "info")
    rep = filter_report(rep, min_sev if min_sev in SEVERITIES else "info")
    if a.score:
        rc = _emit(f"{rep['score']}/100 {rep['grade']}", a.output)
    elif a.format == "text" and not a.output:
        banner_lite = color(f"OVoipX v{__version__} — {len(rep['files'])} file(s) audited", C.CYAN + C.BOLD)
        print(banner_lite)
        render_report(rep, not a.no_fix)
        rc = 0
    else:
        fmt = "txt" if a.format == "text" else a.format
        rc = _emit(EXPORTERS[fmt][0](rep), a.output)
    if rc:
        return rc
    fail_on = a.fail_on or CONFIG.get("fail_on", "none")
    if fail_on and fail_on != "none" and any(sev_at_least(f["severity"], fail_on) for f in rep["findings"]):
        print(f"[!] findings at or above '{fail_on}' — failing (exit 2)", file=sys.stderr)
        return 2
    return 0
