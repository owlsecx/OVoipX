

from __future__ import annotations
from .deps import Any, Dict, List, Tuple
from .finding_model import _SEV_PENALTY
from .ui import C, color

# ═══════════════════════════════════════════════════════════════
# SCORING
# ═══════════════════════════════════════════════════════════════

def compute_score(findings: List[Dict[str, Any]]) -> Tuple[int, str]:
    """100 minus severity penalties; repeated hits of a rule decay (diminishing)."""
    per_rule: Dict[str, int] = {}
    total = 0.0
    for f in findings:
        n = per_rule.get(f["rule"], 0)
        per_rule[f["rule"]] = n + 1
        total += _SEV_PENALTY[f["severity"]] / (1 + n * 0.5)
    score = max(0, int(round(100 - total)))
    if any(f["severity"] == "critical" for f in findings):
        score = min(score, 59)
    return score, _letter(score)

def _letter(score: float) -> str:
    if score >= 97: return "A+"
    if score >= 90: return "A"
    if score >= 80: return "B"
    if score >= 70: return "C"
    if score >= 60: return "D"
    if score >= 40: return "E"
    return "F"

def grade_color(g: str) -> str:
    return {"A+": C.GREEN, "A": C.GREEN, "B": C.CYAN, "C": C.YELLOW,
            "D": C.ORANGE, "E": C.RED, "F": C.RED + C.BOLD}.get(g, C.WHITE)

def score_bar(score: float, width: int = 20) -> str:
    filled = int(width * max(0, min(100, score)) / 100)
    clr = C.GREEN if score >= 80 else C.YELLOW if score >= 60 else C.RED
    return color("█" * filled, clr) + color("░" * (width - filled), C.DIM)
