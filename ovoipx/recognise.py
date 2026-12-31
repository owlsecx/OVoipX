from __future__ import annotations

import re
from pathlib import Path

# ═══════════════════════════════════════════════════════════════
# IS IT A CONFIGURATION OF THIS PRODUCT AT ALL?
# ═══════════════════════════════════════════════════════════════

# One setting that only such a configuration has is enough. A file without any
# is not graded: no finding in it would look like a hardened system.
_KNOWN = re.compile(r"""^\s*\[(?:general|globals|directory|users|agents)\] | ^\s*(?:exten|same|register)\s*=>? | ^\s*type\s*=\s*(?:friend|peer|user|endpoint|auth|aor|transport|identify|registration|global|system)\b | ^\s*(?:allowguest|context|secret|bindaddr|udpbindaddr|enabled|autoload|noload|load|permit|deny|rtpstart|enable)\s*=>?\s*\S | <(?:configuration|document|X-PRE-PROCESS|profile|extension|include|section|user)\b | ^\s*(?:loadmodule|modparam|request_route|(?:branch_|onreply_|failure_|event_)?route\s*[\[{]|listen\s*=|\#!(?:KAMAILIO|OPENSER|SER|MAXCOMPAT|define|ifdef)|children\s*=|mpath\s*=|socket\s*=) | ^\s*(?:VirtualHost|Component)\b | ^\s*(?:modules_enabled|admins|authentication|c2s_\w+|s2s_\w+|allow_registration|pidfile|storage|daemonize|interfaces)\s*= | ^(?:hosts|listen|modules|acl|access_rules|api_permissions|loglevel|s2s_\w+|auth_\w+|certfiles|shaper\w*|host_config|define_macro)\s*:""", re.I | re.M | re.X)
_LIMIT = 2_000_000


def why_unknown(path) -> str:
    """Reason why a file or directory cannot be graded, "" if it can."""
    path = Path(path)
    try:
        files = [path] if path.is_file() else sorted(p for p in path.rglob("*") if p.is_file())[:2000]
    except OSError as e:
        return e.strerror or str(e)
    if not files:
        return "empty directory" if path.is_dir() else "not found"
    denied = ""
    for p in files:
        try:
            with open(p, "rb") as fh:
                text = fh.read(_LIMIT).decode("utf-8", "replace")
        except OSError as e:
            denied = e.strerror or str(e)
            continue
        if _KNOWN.search(text):
            return ""
    return denied or "no VoIP / XMPP server setting in it"
