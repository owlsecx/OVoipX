

from __future__ import annotations
from .recognise import why_unknown
from .presence import denied_notes
from .compare import show_diff
from .compare import read_report
from .compare import compare_reports
from .accepted import apply_accepted
from .accepted import load_accepted
from .ui import _strip_ansi
import io
import contextlib
from .presence import path_exists
from . import ui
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
  OVoipX --root /mnt/image -o report.html --accept accepted.json
  OVoipX --root /mnt/image --baseline old.json    what is new, what was resolved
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
    o.add_argument("--format", choices=sorted(EXPORTERS) + ["text"],
                   help="output format (default: coloured text)")
    o.add_argument("-o", "--output", metavar="FILE", help="write report to FILE")
    o.add_argument("--accept", metavar="FILE", help="JSON list of accepted findings (see the README)")
    o.add_argument("--baseline", metavar="OLD.json",
                        help="audit, then show what is new and what was resolved since a saved report")
    o.add_argument("--compare", nargs=2, metavar=("OLD.json", "NEW.json"), help="compare two saved reports")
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
    ap = build_parser()
    args = ap.parse_args(argv)
    if args.no_color:
        ui._NO_COLOR = True
    by_name = Path(args.output).suffix.lower().lstrip(".") if args.output else ""
    fmt = args.format or (by_name if by_name in EXPORTERS else "text")
    if args.compare:
        try:
            diff = compare_reports(*(read_report(p) for p in args.compare))
        except (OSError, ValueError) as e:
            print(f"[ERROR] {e}", file=sys.stderr)
            return 1
        return show_diff(diff, "txt" if fmt == "text" else fmt, args.output, args.fail_on or CONFIG.get("fail_on", "none"), _emit)
    if args.demo:
        if not args.output:
            return run_demo(verbose=True)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = run_demo(verbose=True)
        return _emit(_strip_ansi(buf.getvalue()), args.output) or rc
    if args.list_rules is not None:
        render_rule_list(args.list_rules.lower())
        return 0
    if args.explain:
        return 0 if explain_rule(args.explain) else 1
    if args.template is not None:
        if not args.template:
            for n, (k, _t) in TEMPLATES.items():
                print(f"  {n:<42} {k}")
            return 0
        name = args.template
        if name not in TEMPLATES:
            cands = [n for n in TEMPLATES if Path(n).name == name or name in n]
            if len(cands) != 1:
                print(f"[ERROR] unknown template '{name}'. Available: {', '.join(TEMPLATES)}",
                      file=sys.stderr)
                return 1
            name = cands[0]
        return _emit(render_template(name), args.output)
    if args.discover:
        for k, pth in discover(args.discover):
            print(f"{k}\t{pth}")
        return 0
    targets: List[Target] = []
    targets += [("asterisk", d) for d in args.asterisk]
    targets += [("freeswitch", d) for d in args.freeswitch]
    targets += [("kamailio", f) for f in args.kamailio]
    targets += [("xmpp", f) for f in args.xmpp]
    for r in args.root:
        if not path_exists(Path(r).expanduser()):
            print(f"[ERROR] root not found: {r}", file=sys.stderr)
            return 1
        found = discover(r)
        if not found:
            print(f"[!] no VoIP/XMPP configuration found under {r}", file=sys.stderr)
        targets += found
    if args.scan:
        st = system_targets()
        if not st:
            print("[!] no configuration found in standard system paths", file=sys.stderr)
        targets += st
    if not targets:
        if args.root or args.scan:
            return 0
        ap.print_help()
        return 1
    for k, pth in targets:
        if not path_exists(Path(pth).expanduser()):
            print(f"[ERROR] {k} target not found: {pth}", file=sys.stderr)
            return 1
    named = set(args.asterisk + args.freeswitch + args.kamailio + args.xmpp)
    skipped = [(p, why) for _, p in targets for why in [why_unknown(Path(p).expanduser())] if why]
    for p, why in skipped:
        print(("[ERROR] " if p in named else "[!] skipped, ") + f"not graded: {p} ({why})", file=sys.stderr)
    targets = [t for t in targets if t[1] not in dict(skipped)]
    if not targets:
        return 1
    accepted = []
    if args.accept or CONFIG.get("accept_file"):
        try:
            accepted = load_accepted(args.accept or CONFIG["accept_file"])
        except (OSError, ValueError) as e:
            print(f"[ERROR] {e}", file=sys.stderr)
            return 1
    rep = audit_targets(targets)
    if accepted:
        rep = apply_accepted(rep, accepted)
    rep["errors"] += denied_notes()
    min_sev = args.min_severity or CONFIG.get("min_severity", "info")
    rep = filter_report(rep, min_sev if min_sev in SEVERITIES else "info")
    rep["min_severity"] = min_sev
    if args.baseline:
        try:
            diff = compare_reports(read_report(args.baseline), rep)
        except (OSError, ValueError) as e:
            print(f"[ERROR] {e}", file=sys.stderr)
            return 1
        return show_diff(diff, "txt" if fmt == "text" else fmt, args.output, args.fail_on or CONFIG.get("fail_on", "none"), _emit)
    if args.score:
        rc = _emit(f"{rep['score']}/100 {rep['grade']}", args.output)
    elif fmt == "text" and not args.output:
        banner_lite = color(f"OVoipX v{__version__} — {len(rep['files'])} file(s) audited", C.CYAN + C.BOLD)
        print(banner_lite)
        render_report(rep, not args.no_fix)
        rc = 0
    else:
        rc = _emit(EXPORTERS["txt" if fmt == "text" else fmt][0](rep), args.output)
    if rc:
        return rc
    fail_on = args.fail_on or CONFIG.get("fail_on", "none")
    if fail_on and fail_on != "none" and any(sev_at_least(f["severity"], fail_on) for f in rep["findings"]):
        print(f"[!] findings at or above '{fail_on}' — failing (exit 2)", file=sys.stderr)
        return 2
    return 1 if any(p in named for p, _ in skipped) else 0
