<h1 align="center">🦉 OVoipX</h1>

<p align="center"><b>VoIP / RTC Server Configuration Auditor</b></p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-ONetwork-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OVoipX/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Use only on systems you own or have explicit written permission to test. Unauthorised use is illegal.

## 📌 Overview

OVoipX is an offline, read-only VoIP server configuration auditor for Asterisk and FreeSWITCH that parses sip.conf/pjsip.conf, extensions and FreeSWITCH XML with stdlib-only parsers. It flags default/weak SIP credentials, guest/anonymous access, toll-fraud dial-plan patterns, missing transport encryption (TLS/SRTP) and exposed management interfaces. Secrets are masked, findings are mapped to CWE and MITRE ATT&CK, and reports export to HTML, TXT, Markdown, JSON, CSV or SARIF.

---

## ✨ Features

- Parsers for Asterisk sip.conf/pjsip.conf/extensions.conf/manager.conf and FreeSWITCH XML/vars
- Credential checks: default/weak/plaintext SIP secrets (masked), guest/anonymous SIP access
- Toll-fraud dial-plan analysis (unrestricted outbound contexts, dangerous patterns)
- Transport security: missing TLS/SRTP, UDP SIP exposure and allowguest/allowtransfer risks
- Management-interface exposure (AMI/ARI, ESL) binding and credential review
- Secrets masked, CWE+ATT&CK mapping and HTML/TXT/MD/JSON/CSV/SARIF export with --fail-on gating
- **Accepted findings** — a JSON list with reason and end date keeps known exceptions out of the score
- **Comparison** — what is new and what was resolved since an earlier report
- **No false A** — a file without any VoIP / XMPP server setting is refused instead of graded

---

## ⚙️ Requirements

- **Linux**
- **Python 3.8+**, standard library only

## 📥 Install

```bash
git clone https://github.com/owlsecx/OVoipX.git
cd OVoipX
pip install .          # installs the `OVoipX` command
# or run it without installing:
python3 -m ovoipx
```

## 🚀 Usage

```bash
OVoipX --asterisk /etc/asterisk
OVoipX --freeswitch /etc/freeswitch --min-severity high
OVoipX --kamailio /etc/kamailio/kamailio.cfg --format sarif -o kam.sarif
OVoipX --xmpp /etc/prosody/prosody.cfg.lua
OVoipX --root /srv/backups/pbx --format md -o report.md
OVoipX --scan --fail-on critical
OVoipX --list-rules
OVoipX --explain AST-DP-001
OVoipX --template pjsip.conf
OVoipX --demo
OVoipX --help

# without installing:
python3 -m ovoipx --help
OVoipX --root ./image -o report.html            # the file name decides the format
OVoipX --root ./image --accept accepted.json    # known exceptions, see below
OVoipX --root ./image --baseline old.json       # new and resolved findings
OVoipX --compare old.json new.json -o diff.html # two saved reports
```

Exit codes: `0` done, `1` error or a file that is not a VoIP / XMPP server configuration, `2` the
`--fail-on` level was reached (with a comparison: by a new finding), `3` the self-test failed.

### Accepted findings

```json
[
  {"rule": "XMPP-E-004", "where": "*", "reason": "decided by the team", "expires": "2027-06-30"}
]
```

`where` is compared with the file, `file:line`, the target and the evidence of a finding and may
use `*` and `?`; `expires` is optional. Accepted findings leave the score but stay listed.

## 🗂️ Project layout

A Python package (`ovoipx/`): `asterisk_checks`, `asterisk_parser`, `cli`, `config`, `constants`, `demo`, `deps`, `dialplan`, `discovery`, `ejabberd`, `entry_point`, `export`, `finding_model`, `freeswitch`, `interactive`, `kamailio`, `prosody`, `render`, `rules`, `save`, `scoring`, `secrets`, `templates`, `accepted`, `compare`, `html_report`, `htmlkit`, `interrupt`, `recognise`, `view`, `ui`.

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OVoipX/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
