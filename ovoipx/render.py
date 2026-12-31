

from __future__ import annotations
from .accepted import accepted_text
from .deps import Any, Dict, List, Path
from .finding_model import PLATFORMS, SEVERITIES, _SEV_COLOR, _SEV_RANK, sev_label
from .rules import MITRE_NAMES, RULES
from .scoring import grade_color, score_bar
from .ui import C, color, ok, section, table, warn, wrap_print

# ═══════════════════════════════════════════════════════════════
# RENDERING (terminal)
# ═══════════════════════════════════════════════════════════════

def render_summary(rep: Dict[str, Any]) -> None:
    section("Summary")
    g = rep["grade"]
    print(f"  Score    : {score_bar(rep['score'])} {color(str(rep['score']) + '/100', C.BOLD)}  "
          f"Grade {color(g, grade_color(g) + C.BOLD)}")
    plats = ", ".join(PLATFORMS.get(x, x) for x in rep["platforms"]) or "-"
    print(f"  Platforms: {color(plats, C.CYAN)}")
    print(f"  Files    : {len(rep['files'])}   Findings: {len(rep['findings'])}   "
          f"Time: {rep['elapsed']}s")
    cnt = rep["counts"]
    print("  Severity : " + "  ".join(color(f"{s}={cnt.get(s, 0)}", _SEV_COLOR[s])
                                       for s in SEVERITIES))
    for e in rep.get("errors", []):
        warn(e)

def render_findings(rep: Dict[str, Any], show_fix: bool = True) -> None:
    if not rep["findings"]:
        ok("No findings at the selected severity — configuration looks hardened.")
        return
    by_plat: Dict[str, List[Dict[str, Any]]] = {}
    for f in rep["findings"]:
        by_plat.setdefault(f["platform"], []).append(f)
    for plat, items in by_plat.items():
        section(f"{PLATFORMS.get(plat, plat)} — {len(items)} finding(s)")
        for f in items:
            loc = f"{Path(f['file']).name}:{f['line']}" if f["line"] else Path(f["file"]).name
            print(f"  {sev_label(f['severity'])} {color(f['rule'], C.MAGENTA)}  "
                  f"{color(f['title'], C.WHITE + C.BOLD)}")
            print(f"        {color(loc, C.CYAN)}  {color(f['evidence'], C.DIM)}")
            if f.get("detail"):
                print(f"        {color('↳ ' + f['detail'], C.DIM)}")
            print(f"        {color(f['cwe'], C.YELLOW)}  {color('ATT&CK ' + f['mitre'], C.YELLOW)} "
                  f"{color(MITRE_NAMES.get(f['mitre'], ''), C.DIM)}")
            if show_fix:
                wrap_print("Fix: " + f["remediation"], indent=8, clr=C.GREEN)

def render_report(rep: Dict[str, Any], show_fix: bool = True) -> None:
    render_summary(rep)
    render_findings(rep, show_fix)
    if rep["findings"]:
        section("Top rules")
        agg: Dict[str, int] = {}
        for f in rep["findings"]:
            agg[f["rule"]] = agg.get(f["rule"], 0) + 1
        rows = [[r, sev_label(RULES[r]["severity"]), str(n), RULES[r]["title"]]
                for r, n in sorted(agg.items(), key=lambda kv: (-_SEV_RANK[RULES[kv[0]]["severity"]], -kv[1]))[:12]]
        table(["Rule", "Severity", "Hits", "Title"], rows, max_col=56)
    print(accepted_text(rep), end="")
