

from __future__ import annotations
from .presence import path_exists, path_is_file
from .deps import List, Optional, Path, Set, Tuple, os, re
from .config import CONFIG
from .secrets import read_text

# ═══════════════════════════════════════════════════════════════
# ASTERISK CONFIG PARSER (INI dialect with templates & includes)
# ═══════════════════════════════════════════════════════════════

class AstSection:
    def __init__(self, name: str, path: str, line: int) -> None:
        self.name = name
        self.path = path
        self.line = line
        self.is_template = False
        self.templates: List[str] = []
        self.items: List[Tuple[str, str, int]] = []

    def own(self, key: str) -> List[Tuple[str, int]]:
        k = key.lower()
        return [(v, ln) for kk, v, ln in self.items if kk == k]

    def __repr__(self) -> str:
        return f"AstSection({self.name!r}, {len(self.items)} items)"

class AstConf:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.sections: List[AstSection] = []
        self.includes: List[str] = []

    def by_name(self, name: str) -> List[AstSection]:
        return [s for s in self.sections if s.name.lower() == name.lower()]

    def first(self, name: str) -> Optional[AstSection]:
        l = self.by_name(name)
        return l[0] if l else None

    def get(self, sec: AstSection, key: str, _depth: int = 0) -> Optional[Tuple[str, int]]:
        """Resolve a key honouring template inheritance (last definition wins)."""
        own = sec.own(key)
        if own:
            return own[-1]
        if _depth > 10:
            return None
        for tname in reversed(sec.templates):
            for t in self.by_name(tname):
                r = self.get(t, key, _depth + 1)
                if r:
                    return r
        return None

    def getv(self, sec: AstSection, key: str, default: str = "") -> str:
        r = self.get(sec, key)
        return r[0] if r else default

    def getall(self, sec: AstSection, key: str, _depth: int = 0) -> List[Tuple[str, int]]:
        out = list(sec.own(key))
        if _depth <= 10:
            for tname in sec.templates:
                for t in self.by_name(tname):
                    out.extend(self.getall(t, key, _depth + 1))
        return out

    def real_sections(self) -> List[AstSection]:
        return [s for s in self.sections if not s.is_template]

_AST_SEC_RE = re.compile(r"^\[([^\]]+)\]\s*(?:\(([^)]*)\))?")
_AST_KV_RE = re.compile(r"^([A-Za-z0-9_.\-]+)\s*(=>|=)\s*(.*)$")

def _strip_ast_comment(line: str) -> str:
    out = []
    i = 0
    while i < len(line):
        ch = line[i]
        if ch == "\\" and i + 1 < len(line) and line[i + 1] == ";":
            out.append(";"); i += 2; continue
        if ch == ";":
            break
        out.append(ch); i += 1
    return "".join(out).rstrip()

def parse_asterisk(path: Path, _seen: Optional[Set[str]] = None, _into: Optional[AstConf] = None) -> AstConf:
    conf = _into or AstConf(path)
    seen = _seen if _seen is not None else set()
    rp = str(path.resolve()) if path_exists(path) else str(path)
    if rp in seen:
        return conf
    seen.add(rp)
    text = read_text(path)
    if text is None:
        return conf
    cur: Optional[AstSection] = conf.sections[-1] if conf.sections else None
    in_block = False
    for ln, raw in enumerate(text.splitlines(), 1):
        line = raw
        if in_block:
            if "--;" in line:
                line = line.split("--;", 1)[1]; in_block = False
            else:
                continue
        if ";--" in line:
            before, after = line.split(";--", 1)
            if "--;" in after:
                line = before + after.split("--;", 1)[1]
            else:
                line = before; in_block = True
        line = _strip_ast_comment(line).strip()
        if not line:
            continue
        if line.startswith("#include") or line.startswith("#tryinclude"):
            target = line.split(None, 1)[1].strip().strip('"<>') if " " in line else ""
            if target:
                conf.includes.append(target)
                if CONFIG.get("follow_includes", True):
                    base = path.parent
                    pat = target if os.path.isabs(target) else str(base / target)
                    for inc in sorted(Path(pat).parent.glob(Path(pat).name)) if any(c in pat for c in "*?[") else [Path(pat)]:
                        if path_is_file(inc):
                            parse_asterisk(inc, seen, conf)
                    cur = conf.sections[-1] if conf.sections else cur
            continue
        m = _AST_SEC_RE.match(line)
        if m:
            cur = AstSection(m.group(1).strip(), str(path), ln)
            opts = [o.strip() for o in (m.group(2) or "").split(",") if o.strip()]
            for o in opts:
                if o == "!":
                    cur.is_template = True
                elif o == "+":
                    prev = conf.first(cur.name)
                    if prev:
                        cur = prev
                        break
                else:
                    cur.templates.append(o)
            if cur not in conf.sections:
                conf.sections.append(cur)
            continue
        m = _AST_KV_RE.match(line)
        if m and cur is not None:
            cur.items.append((m.group(1).lower(), m.group(3).strip(), ln))
    return conf
