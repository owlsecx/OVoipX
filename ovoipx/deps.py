

#!/usr/bin/env python3
# ============================================================
#        OVoipX — VoIP / RTC Server Configuration Auditor
#    Asterisk | FreeSWITCH | Kamailio | OpenSIPS | XMPP
#     Toll-Fraud | Enumeration | AMI | ESL | TLS | SRTP
#
#   Author  : khaled.s.haddad
#   Website : owlsec.org
#   Version : 1.0  — Professional Edition
#   License : GPL-3.0
#   Python  : 3.8+
#
#   Changelog v1.0
#   ─────────────────────────────────────────────────────────
#   [NEW]  Offline, read-only auditing of VoIP/RTC configs —
#          nothing is sent on the network, nothing is modified
#   [NEW]  Asterisk chan_sip (sip.conf) + chan_pjsip (pjsip.conf)
#          parser with templates, #include and inheritance
#   [NEW]  Dialplan analyzer (extensions.conf) — include-graph
#          reachability from untrusted contexts to outbound
#          trunks (toll fraud), System()/Shell() injection,
#          unfiltered ${EXTEN} patterns, DISA, remote AGI
#   [NEW]  AMI (manager.conf), HTTP (http.conf) and ARI checks
#   [NEW]  FreeSWITCH vars.xml / event_socket / sofia / acl /
#          directory / xml_rpc analyzer
#   [NEW]  Kamailio / OpenSIPS .cfg with #!define/#!ifdef
#          preprocessor — pike, ratelimit, REGISTER auth, TLS
#   [NEW]  Prosody (prosody.cfg.lua) and ejabberd (ejabberd.yml)
#          analyzers with a built-in mini YAML / Lua parser
#   [NEW]  Weak-secret engine (masked — secrets never printed)
#   [NEW]  CWE + MITRE ATT&CK mapping, score & A+…F grade
#   [NEW]  Exports TXT / Markdown / JSON / CSV / SARIF 2.1.0
#   [NEW]  Hardened configuration templates for every platform
#   [NEW]  Self-test demo (weak vs hardened corpora)
#   [NEW]  Full CLI mode (--asterisk, --root, --scan, ...)
# ============================================================

from __future__ import annotations

import argparse
import concurrent.futures as cf
import csv
import hashlib
import io
import json
import os
import re
import secrets as _secrets
import shutil
import stat
import subprocess
import sys
import tempfile
import textwrap
import time
import traceback
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple
