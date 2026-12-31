

from __future__ import annotations
from .accepted import accepted_text
from .html_report import report_to_html
from .deps import Any, Dict, List, Path, Set, Tuple, csv, hashlib, io, json, re
from .constants import __version__, __website__
from .finding_model import SEVERITIES, _SARIF_LEVEL
from .rules import MITRE_NAMES, RULES

# ═══════════════════════════════════════════════════════════════
# EXPORTERS — TXT / MD / JSON / CSV / SARIF
# ═══════════════════════════════════════════════════════════════

def report_to_txt(rep: Dict[str, Any]) -> str:
    out = io.StringIO()
    w = out.write
    w(f"OVoipX v{__version__} — VoIP/RTC configuration audit\n")
    w(f"Generated : {rep['generated']}\n")
    w(f"Score     : {rep['score']}/100  Grade {rep['grade']}\n")
    w(f"Platforms : {', '.join(rep['platforms']) or '-'}\n")
    w(f"Files     : {len(rep['files'])}\n")
    w("Counts    : " + ", ".join(f"{s}={rep['counts'].get(s, 0)}" for s in SEVERITIES) + "\n")
    w("=" * 72 + "\n")
    for f in rep["findings"]:
        w(f"[{f['severity'].upper()}] {f['rule']} {f['title']}\n")
        w(f"  file     : {f['file']}:{f['line']}\n")
        w(f"  evidence : {f['evidence']}\n")
        if f.get("detail"):
            w(f"  detail   : {f['detail']}\n")
        w(f"  mapping  : {f['cwe']} / ATT&CK {f['mitre']} {MITRE_NAMES.get(f['mitre'], '')}\n")
        w(f"  fix      : {f['remediation']}\n\n")
    for e in rep.get("errors", []):
        w(f"[ERROR] {e}\n")
    w(f"-- {__website__}\n")
    return out.getvalue() + accepted_text(rep)

def _md_esc(s: str) -> str:
    return str(s).replace("|", "\\|").replace("\n", " ")

def report_to_md(rep: Dict[str, Any]) -> str:
    L: List[str] = []
    L.append(f"# OVoipX audit report\n")
    L.append(f"*Generated {rep['generated']} — OVoipX v{__version__} ({__website__})*\n")
    L.append(f"**Score:** {rep['score']}/100 — **Grade {rep['grade']}**  ")
    L.append(f"**Platforms:** {', '.join(rep['platforms']) or '-'}  ")
    L.append(f"**Files analysed:** {len(rep['files'])}\n")
    L.append("| Severity | Count |\n|---|---|")
    for s in SEVERITIES:
        L.append(f"| {s} | {rep['counts'].get(s, 0)} |")
    L.append("\n## Findings\n")
    L.append("| Sev | Rule | Title | Location | Evidence | CWE | ATT&CK |")
    L.append("|---|---|---|---|---|---|---|")
    for f in rep["findings"]:
        loc = f"{Path(f['file']).name}:{f['line']}"
        L.append(f"| {f['severity']} | {f['rule']} | {_md_esc(f['title'])} | `{_md_esc(loc)}` | "
                 f"{_md_esc(f['evidence'])} | {f['cwe']} | {f['mitre']} |")
    L.append("\n## Remediation\n")
    done: Set[str] = set()
    for f in rep["findings"]:
        if f["rule"] in done:
            continue
        done.add(f["rule"])
        L.append(f"### {f['rule']} — {f['title']}\n")
        L.append(RULES[f["rule"]]["description"] + "\n")
        L.append(f"**Fix:** {f['remediation']}\n")
    return "\n".join(L) + "\n" + accepted_text(rep, "md")

def report_to_json(rep: Dict[str, Any]) -> str:
    return json.dumps(rep, indent=2, ensure_ascii=False)

def report_to_csv(rep: Dict[str, Any]) -> str:
    out = io.StringIO()
    wr = csv.writer(out)
    wr.writerow(["severity", "rule", "platform", "title", "file", "line", "evidence",
                 "detail", "cwe", "mitre", "remediation"])
    for f in rep["findings"]:
        wr.writerow([f["severity"], f["rule"], f["platform"], f["title"], f["file"], f["line"],
                     f["evidence"], f.get("detail", ""), f["cwe"], f["mitre"], f["remediation"]])
    return out.getvalue()

def report_to_sarif(rep: Dict[str, Any]) -> str:
    used = sorted({f["rule"] for f in rep["findings"]})
    rules = []
    for rid in used:
        r = RULES[rid]
        rules.append({
            "id": rid, "name": re.sub(r"[^A-Za-z0-9]", "", r["title"].title())[:60],
            "shortDescription": {"text": r["title"]},
            "fullDescription": {"text": r["description"]},
            "help": {"text": r["remediation"]},
            "defaultConfiguration": {"level": _SARIF_LEVEL[r["severity"]]},
            "properties": {"tags": ["security", r["platform"], r["cwe"], "ATT&CK:" + r["mitre"]],
                           "security-severity": {"critical": "9.5", "high": "8.0", "medium": "5.5",
                                                 "low": "3.0", "info": "1.0"}[r["severity"]]},
        })
    results = []
    for f in rep["findings"]:
        res: Dict[str, Any] = {
            "ruleId": f["rule"], "level": _SARIF_LEVEL[f["severity"]],
            "message": {"text": f"{f['title']}: {f['evidence']}"},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": Path(f["file"]).as_posix()},
                "region": {"startLine": max(1, f["line"])}}}],
            "partialFingerprints": {"ovoipx/v1": hashlib.sha256(
                f"{f['rule']}|{f['file']}|{f['evidence']}".encode()).hexdigest()[:32]},
        }
        results.append(res)
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "OVoipX", "version": __version__,
                                      "informationUri": f"https://{__website__}",
                                      "rules": rules}},
                  "results": results}],
    }
    return json.dumps(sarif, indent=2)

EXPORTERS: Dict[str, Tuple[Any, str]] = {
    "txt": (report_to_txt, ".txt"), "md": (report_to_md, ".md"),
    "json": (report_to_json, ".json"), "csv": (report_to_csv, ".csv"),
    "sarif": (report_to_sarif, ".sarif"),
    "html": (report_to_html, ".html"),
}
