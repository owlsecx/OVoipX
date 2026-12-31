

from __future__ import annotations
from .compare import DIFF_FORMATS, compare_reports, read_report, render_diff
from .recognise import why_unknown
from .presence import denied_notes
from .accepted import load_accepted
from .accepted import apply_accepted
from .presence import path_exists, path_is_dir, path_is_file
from .deps import Any, Dict, List, Optional, Path, Tuple, sys, time
from .config import CONFIG, _CONFIG_FILE, save_config
from .constants import __author__, __version__, __website__
from .demo import run_demo
from .discovery import Target, audit_targets, discover, filter_report, system_targets
from .export import report_to_txt
from .finding_model import PLATFORMS, SEVERITIES, sev_label
from .render import render_report
from .rules import MITRE_NAMES, RULES
from .save import offer_clipboard, offer_export, offer_save
from .templates import TEMPLATES, render_template
from .ui import C, _NO_COLOR, ask, banner, clear, color, err, info, menu_choice, ok, pause, print_header, section, spinner_run, table, terminal_width, warn, wrap_print

# ═══════════════════════════════════════════════════════════════
# MODULES (interactive)
# ═══════════════════════════════════════════════════════════════

_LAST: Dict[str, Any] = {}

def _ask_path(prompt: str, must: str = "any") -> Optional[str]:
    v = ask(prompt, CONFIG.get("last_root", "") if must == "dir" else "").strip().strip("'\"")
    if not v:
        err("No path entered."); return None
    p = Path(v).expanduser()
    if must == "dir" and not path_is_dir(p):
        err(f"Not a directory: {p}"); return None
    if must == "file" and not path_is_file(p):
        err(f"Not a file: {p}"); return None
    if not path_exists(p):
        err(f"Path not found: {p}"); return None
    return str(p)

def _without_accepted(rep: Dict[str, Any]) -> Dict[str, Any]:
    """Leave out what the list of the settings accepts, and say what could not be read."""
    if CONFIG.get("accept_file"):
        try:
            rep = apply_accepted(rep, load_accepted(CONFIG["accept_file"]))
        except (OSError, ValueError) as e:
            err("Accepted list not used: " + str(e))
    for note in denied_notes():
        warn(note)
    return dict(rep, min_severity=CONFIG.get("min_severity", "info"))


def _run_and_show(targets: List[Target], title: str, label: str) -> None:
    print_header(title)
    if not targets:
        warn("Nothing to audit — no VoIP/XMPP configuration found.")
        return
    for _, p in targets:
        why = why_unknown(Path(p).expanduser())
        if why:
            err(f"Not graded: {p} ({why})")
    targets = [t for t in targets if not why_unknown(Path(t[1]).expanduser())]
    if not targets:
        return
    for k, pth in targets:
        info(f"{k:<10} {pth}")
    rep = _without_accepted(spinner_run(lambda: audit_targets(targets), "auditing"))
    rep = filter_report(rep, CONFIG.get("min_severity", "info"))
    _LAST["report"] = rep
    render_report(rep, CONFIG.get("show_remediation", True))
    offer_export(rep, label)
    offer_clipboard(report_to_txt(rep))

def module_asterisk() -> None:
    p = _ask_path("Asterisk config directory (e.g. /etc/asterisk)", "dir")
    if p:
        _run_and_show([("asterisk", p)], "Asterisk audit", "asterisk")

def module_freeswitch() -> None:
    p = _ask_path("FreeSWITCH conf directory (e.g. /etc/freeswitch)", "dir")
    if p:
        _run_and_show([("freeswitch", p)], "FreeSWITCH audit", "freeswitch")

def module_kamailio() -> None:
    p = _ask_path("Kamailio/OpenSIPS .cfg file", "file")
    if p:
        _run_and_show([("kamailio", p)], "Kamailio / OpenSIPS audit", "kamailio")

def module_xmpp() -> None:
    p = _ask_path("prosody.cfg.lua or ejabberd.yml", "file")
    if p:
        _run_and_show([("xmpp", p)], "XMPP server audit", "xmpp")

def module_discover() -> None:
    p = _ask_path("Root directory to auto-discover", "dir")
    if not p:
        return
    CONFIG["last_root"] = p
    save_config(CONFIG)
    targets = spinner_run(lambda: discover(p), "discovering")
    _run_and_show(targets, f"Auto-discovery — {p}", "discover")

def module_scan() -> None:
    _run_and_show(system_targets(), "System scan (standard install paths)", "system")

def render_rule_list(platform: str = "") -> None:
    rows = []
    for rid, r in RULES.items():
        if platform and r["platform"] not in (platform, "generic"):
            continue
        rows.append([rid, sev_label(r["severity"]), r["platform"], r["cwe"], r["mitre"], r["title"]])
    table(["Rule", "Severity", "Platform", "CWE", "ATT&CK", "Title"], rows, max_col=58)
    print()
    info(f"{len(rows)} rule(s)")

def module_rules() -> None:
    print_header("Rule catalogue")
    plat = ask("Filter platform (asterisk/freeswitch/kamailio/prosody/ejabberd, blank=all)", "")
    render_rule_list(plat.lower())

def explain_rule(rid: str) -> bool:
    r = RULES.get(rid.upper())
    if not r:
        cands = [k for k in RULES if rid.upper() in k]
        err(f"Unknown rule '{rid}'." + (f" Did you mean: {', '.join(cands[:5])}" if cands else ""))
        return False
    print_header(f"{r['id']} — {r['title']}")
    print(f"  Severity : {sev_label(r['severity'])}")
    print(f"  Platform : {PLATFORMS.get(r['platform'], r['platform'])}")
    print(f"  CWE      : {r['cwe']}")
    print(f"  ATT&CK   : {r['mitre']} {MITRE_NAMES.get(r['mitre'], '')}")
    section("Description")
    wrap_print(r["description"], indent=4, clr=C.WHITE)
    section("Remediation")
    wrap_print(r["remediation"], indent=4, clr=C.GREEN)
    return True

def module_explain() -> None:
    rid = ask("Rule ID (e.g. AST-DP-001)")
    if rid:
        explain_rule(rid)

def module_templates() -> None:
    print_header("Hardened configuration templates")
    names = list(TEMPLATES)
    opts = {str(i + 1): n for i, n in enumerate(names)}
    try:
        ch = menu_choice(opts, "Template")
    except EOFError:
        return
    if not ch:
        return
    name = opts[ch]
    txt = render_template(name)
    section(name)
    print(color(txt, C.WHITE))
    warn("Secrets above are freshly generated random values — store them in your vault.")
    offer_save(txt, Path(name).name)
    offer_clipboard(txt)

def module_demo() -> None:
    rc = spinner_run(lambda: run_demo(verbose=False), "self-test")
    run_demo(verbose=True) if rc != 0 else None
    if rc == 0:
        print_header("OVoipX self-test demo")
        ok("All expected detections confirmed on the weak corpus.")
        ok("Hardened corpus produced no medium+ findings.")
        ok("No secret values leaked into TXT/MD/JSON/CSV/SARIF output.")
        info("Temporary files removed.")

def module_last() -> None:
    rep = _LAST.get("report")
    if not rep:
        warn("No audit in this session yet."); return
    print_header("Last report")
    render_report(rep, CONFIG.get("show_remediation", True))
    offer_export(rep, "last")

def module_compare() -> None:
    print_header("Compare two reports")
    info("Two JSON reports of OVoipX; a line that only moved is no difference.")
    old = ask("Older report")
    new = ask("Newer report") if old else ""
    if not new:
        err("No path entered.")
        return
    try:
        diff = compare_reports(read_report(old), read_report(new))
    except (OSError, ValueError) as e:
        err(str(e))
        return
    render_diff(diff)
    offer_save(DIFF_FORMATS["html"](diff), "ovoipx-comparison.html")


def module_settings() -> None:
    print_header("Settings")
    rows = [[k, str(v)] for k, v in CONFIG.items()]
    table(["Key", "Value"], rows)
    print()
    key = ask("Key to change (blank = back)")
    if not key:
        return
    if key not in CONFIG:
        err("Unknown key."); return
    cur = CONFIG[key]
    raw = ask(f"New value for {key}", str(cur))
    try:
        if isinstance(cur, bool):
            CONFIG[key] = raw.lower() in ("1", "true", "yes", "y", "on")
        elif isinstance(cur, int):
            CONFIG[key] = int(raw)
        else:
            if key in ("min_severity",) and raw not in SEVERITIES:
                err(f"Must be one of {SEVERITIES}"); return
            if key == "fail_on" and raw not in SEVERITIES + ["none"]:
                err("Must be a severity or 'none'"); return
            CONFIG[key] = raw
    except ValueError:
        err("Invalid value."); return
    if save_config(CONFIG):
        ok(f"Saved → {_CONFIG_FILE}")

def module_about() -> None:
    print_header("About OVoipX")
    wrap_print("OVoipX is an offline, read-only configuration auditor for VoIP and real-time "
               "communication servers: Asterisk (chan_sip, PJSIP, dialplan, AMI, HTTP/ARI), "
               "FreeSWITCH, Kamailio/OpenSIPS and the Prosody/ejabberd XMPP servers. It finds "
               "toll-fraud paths, extension enumeration, default and weak credentials (always "
               "masked), exposed management interfaces and missing TLS/SRTP, maps every finding "
               "to CWE and MITRE ATT&CK, scores the deployment and ships hardened templates.",
               indent=4, clr=C.WHITE)
    print()
    print(f"  Version  : {__version__} — Professional Edition")
    print(f"  Author   : {__author__}")
    print(f"  Website  : {__website__}")
    print(f"  License  : GPL-3.0")
    print(f"  Rules    : {len(RULES)}")
    print(f"  Settings : {_CONFIG_FILE}")

_MENU_ITEMS: List[Tuple[str, str, str, str]] = [
    ("1", C.GREEN, "Asterisk", "sip/pjsip/extensions/manager/http/ari"),
    ("2", C.GREEN, "FreeSWITCH", "vars, event_socket, sofia, acl, directory"),
    ("3", C.GREEN, "Kamailio/OpenSIPS", "pike, ratelimit, REGISTER auth, TLS"),
    ("4", C.GREEN, "XMPP", "prosody.cfg.lua / ejabberd.yml"),
    ("5", C.CYAN, "Auto-discover", "walk a root dir for all configs"),
    ("6", C.CYAN, "System scan", "standard /etc install paths"),
    ("7", C.YELLOW, "Rule catalogue", "all rules with CWE / ATT&CK"),
    ("8", C.YELLOW, "Explain rule", "details & remediation"),
    ("9", C.YELLOW, "Hardened templates", "secure baselines, random secrets"),
    ("L", C.BLUE, "Last report", "re-show / export"),
    ("D", C.MAGENTA, "Demo self-test", "weak vs hardened corpora"),
    ("C", C.CYAN, "Compare reports", "what is new, what was resolved"),
    ("S", C.BLUE, "Settings", str(_CONFIG_FILE)),
    ("A", C.BLUE, "About", ""),
    ("X", C.RED, "Exit", ""),
]

_DISPATCH: Dict[str, Any] = {
    "1": module_asterisk, "2": module_freeswitch, "3": module_kamailio, "4": module_xmpp,
    "5": module_discover, "6": module_scan, "7": module_rules, "8": module_explain,
    "9": module_templates, "L": module_last, "D": module_demo, "C": module_compare, "S": module_settings,
    "A": module_about,
}

def main_menu() -> None:
    while True:
        clear(); banner()
        for key, clr, label, desc in _MENU_ITEMS:
            desc_s = color(f"─ {desc}", C.DIM) if desc else ""
            print(f"  {color('['+key+']', clr):<{14 if _NO_COLOR else 23}}{color(f'{label:<20}', C.WHITE)} {desc_s}")
        print()
        print(color("─" * min(terminal_width(), 70), C.CYAN))
        try:
            choice = input(color("[»] Select option: ", C.YELLOW)).strip().upper()
        except EOFError:
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        if choice == "X":
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        fn = _DISPATCH.get(choice)
        if fn:
            clear()
            try:
                fn()
            except KeyboardInterrupt:
                warn("Operation cancelled.")
            except EOFError:
                print()
            try:
                pause()
            except EOFError:
                print()
                sys.exit(0)
        else:
            err(f"Unknown option '{choice}'.")
            time.sleep(1)
