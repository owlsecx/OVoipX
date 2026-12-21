

from __future__ import annotations
from .deps import Any, Dict, List, Optional, Path, Set, Tuple, hashlib, re, stat
from .config import CONFIG
from .rules import finding

# ═══════════════════════════════════════════════════════════════
# SECRET ENGINE (values are NEVER printed — only masked metadata)
# ═══════════════════════════════════════════════════════════════

_DEFAULT_SECRETS: Set[str] = {
    "1234", "12345", "123456", "1234567", "12345678", "123456789", "0000", "1111",
    "password", "passw0rd", "pass", "secret", "admin", "admin123", "changeme",
    "clucon", "cluecon", "works", "freeswitch", "asterisk", "amp111", "amp109",
    "kamailiorw", "opensipsrw", "letmein", "qwerty", "voip", "sip", "test",
    "welcome", "default", "guest", "root", "toor", "mysecret", "abc123",
}

def _entropy_classes(s: str) -> int:
    return sum(bool(re.search(p, s)) for p in (r"[a-z]", r"[A-Z]", r"[0-9]", r"[^A-Za-z0-9]"))

def weak_secret_reason(secret: str, user: str = "", min_len: int = 12) -> Optional[Tuple[str, str]]:
    """Return (rule_id, reason) when the secret is weak, otherwise None."""
    s = (secret or "").strip().strip("'\"")
    if not s or s.startswith("$") and "{" in s:
        return None
    if s.startswith("$6$") or s.startswith("$5$") or s.startswith("$2"):
        return None  # already hashed
    u = (user or "").strip().lower()
    low = s.lower()
    if u and (low == u or (len(u) >= 3 and u in low and len(s) - len(u) <= 4)):
        return ("VOIP-SEC-001", "secret equals/contains the username")
    if low in _DEFAULT_SECRETS:
        return ("VOIP-SEC-002", "well-known default value")
    if s.isdigit():
        return ("VOIP-SEC-002", "numeric-only secret")
    if len(s) < min_len:
        return ("VOIP-SEC-002", f"short secret ({len(s)} chars < {min_len})")
    if len(set(s)) <= 4:
        return ("VOIP-SEC-002", "very low character diversity")
    if _entropy_classes(s) < 2:
        return ("VOIP-SEC-002", "single character class")
    if re.fullmatch(r"(?i)(.+?)\1+", s):
        return ("VOIP-SEC-002", "repeating pattern")
    return None

def mask(secret: str) -> str:
    s = (secret or "").strip().strip("'\"")
    digest = hashlib.sha256(s.encode("utf-8", "replace")).hexdigest()[:8]
    return f"<masked len={len(s)} sha256:{digest}>"

def _world_readable(path: Path) -> bool:
    try:
        return bool(path.stat().st_mode & stat.S_IROTH)
    except OSError:
        return False

class AuditContext:
    """Collects findings and bookkeeping for one audit run."""

    def __init__(self) -> None:
        self.findings: List[Dict[str, Any]] = []
        self.files: List[str] = []
        self.platforms: Set[str] = set()
        self.errors: List[str] = []
        self._seen: Set[Tuple[str, str, int, str]] = set()
        self._secret_files: Set[str] = set()

    def add(self, f: Dict[str, Any]) -> None:
        key = (f["rule"], f["file"], f["line"], f["evidence"])
        if key in self._seen:
            return
        self._seen.add(key)
        self.findings.append(f)

    def secret(self, value: str, user: str, path: Any, line: int, label: str,
               platform: str) -> None:
        """Evaluate a credential; record weak secrets & file permissions."""
        p = str(path)
        if value and not value.strip().startswith("$${"):
            self._secret_files.add(p)
        res = weak_secret_reason(value, user)
        if res:
            rid, why = res
            self.add(finding(rid, p, line, f"{label} for '{user}' = {mask(value)}",
                             why, platform=platform))

    def note_file(self, path: Any, platform: str) -> None:
        sp = str(path)
        if sp not in self.files:
            self.files.append(sp)
        self.platforms.add(platform)

    def finalize(self) -> None:
        for p in sorted(self._secret_files):
            if _world_readable(Path(p)):
                plat = next((f["platform"] for f in self.findings if f["file"] == p), "generic")
                self.add(finding("VOIP-SEC-003", p, 0, f"mode {_mode_str(Path(p))}",
                                 "file holds credentials", platform=plat))

def _mode_str(p: Path) -> str:
    try:
        return oct(p.stat().st_mode & 0o777)
    except OSError:
        return "?"

def read_text(path: Path) -> Optional[str]:
    try:
        if path.stat().st_size > int(CONFIG.get("max_file_kb", 4096)) * 1024:
            return None
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None

def _truthy(v: Any) -> bool:
    return str(v).strip().strip("'\"").lower() in ("yes", "true", "1", "on", "y")

def _falsy(v: Any) -> bool:
    return str(v).strip().strip("'\"").lower() in ("no", "false", "0", "off", "n")

def _is_wildcard_addr(addr: str) -> bool:
    a = (addr or "").strip().strip("'\"[]")
    a = re.sub(r":\d+$", "", a) if a.count(":") <= 1 else a
    return a in ("", "0.0.0.0", "::", "*", "0", "0.0.0.0/0", "::/0", "any")

def _is_loopback(addr: str) -> bool:
    a = (addr or "").strip().strip("'\"[]")
    return a.startswith("127.") or a in ("::1", "localhost")
