<h1 align="center">🦉 OVoipX</h1>

<p align="center"><b>VoIP / RTC Server Configuration Auditor</b></p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-ONetwork-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center"><a href="https://owlsec.org"><b>owlsec.org</b></a></p>

---

> ⚠️ **AUTHORISED USE ONLY** — Use only on systems you own or have explicit written permission to test. Unauthorised use is illegal.

## 📌 Overview

OVoipX is an offline, read-only VoIP server configuration auditor for Asterisk and FreeSWITCH that parses sip.conf/pjsip.conf, extensions and FreeSWITCH XML with stdlib-only parsers. It flags default/weak SIP credentials, guest/anonymous access, toll-fraud dial-plan patterns, missing transport encryption (TLS/SRTP) and exposed management interfaces. Secrets are masked, findings are mapped to CWE and MITRE ATT&CK, and reports export to TXT, Markdown, JSON, CSV or SARIF.

---

## ✨ Features

- Parsers for Asterisk sip.conf/pjsip.conf/extensions.conf/manager.conf and FreeSWITCH XML/vars
- Credential checks: default/weak/plaintext SIP secrets (masked), guest/anonymous SIP access
- Toll-fraud dial-plan analysis (unrestricted outbound contexts, dangerous patterns)
- Transport security: missing TLS/SRTP, UDP SIP exposure and allowguest/allowtransfer risks
- Management-interface exposure (AMI/ARI, ESL) binding and credential review
- Secrets masked, CWE+ATT&CK mapping and TXT/MD/JSON/CSV/SARIF export with --fail-on gating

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
```

## 🗂️ Project layout

A Python package (`ovoipx/`): `asterisk_checks`, `asterisk_parser`, `cli`, `config`, `constants`, `demo`, `deps`, `dialplan`, `discovery`, `ejabberd`, `entry_point`, `export`, `finding_model`, `freeswitch`, `interactive`, `kamailio`, `prosody`, `render`, `rules`, `save`, `scoring`, `secrets`, `templates`, `ui`.

## 📦 Part of OwlSec Toolkit

275+ original security and privacy tools — [owlsec.org](https://owlsec.org).

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC — [GNU GPL-3.0](LICENSE).
