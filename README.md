# 🦉 OVoipX

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0c10?style=flat-square"/>
  <img src="https://img.shields.io/badge/Category-ONetwork-blue?style=flat-square"/>
  <img src="https://img.shields.io/badge/License-Source_by_2027-red?style=flat-square"/>
  <img src="https://img.shields.io/badge/Part%20of-OwlSec%20Toolkit-7b5ea7?style=flat-square"/>
  <img src="https://img.shields.io/badge/Version-1.0-cyan?style=flat-square"/>
</p>

> **OVoipX** — VoIP / RTC Server Configuration Auditor

---

> ⚠️ **AUTHORISED USE ONLY** — Use only on systems you own or have explicit written permission to test. Unauthorised use is illegal.

---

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
- **No Python installation needed** — runs as a standalone executable

---

## 🚀 Usage

```bash
./OVoipX --asterisk /etc/asterisk
./OVoipX --freeswitch /etc/freeswitch --min-severity high
./OVoipX --kamailio /etc/kamailio/kamailio.cfg --format sarif -o kam.sarif
./OVoipX --xmpp /etc/prosody/prosody.cfg.lua
./OVoipX --root /srv/backups/pbx --format md -o report.md
./OVoipX --scan --fail-on critical
./OVoipX --list-rules
./OVoipX --explain AST-DP-001
./OVoipX --template pjsip.conf
./OVoipX --demo
./OVoipX --help
```

---

## 📦 Part of OwlSec Toolkit

This tool is part of the **OwlSec** suite — a collection of 275+ security and privacy tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Owlsec LLC. All rights reserved — source will be published by 1 January 2027.

*Tools are distributed as pre-built executables until their source is published, by 1 January 2027 at the latest.*

---

## 🔍 Verification & Transparency

This tool is a pre-built executable until its source is published. These files let you see exactly what is inside it,
without the source:

- [`SBOM.cdx.json`](SBOM.cdx.json) — CycloneDX inventory: SHA-256 of this
  binary, bundled CPython version, and every bundled library with its exact
  version and license. Feed it to Grype, Trivy or Dependency-Track to audit
  our dependencies for CVEs yourself.
- [`THIRD-PARTY-NOTICES.md`](THIRD-PARTY-NOTICES.md) — the full license text
  of every third-party component, extracted from this binary.

**No telemetry, no analytics, no licence check-in.** This tool does not phone
home. Verify that claim yourself:

```bash
sudo strace -f -e trace=network ./OVoipX --help   # watch every network call
firejail --net=none ./OVoipX --help               # deny the network entirely
```

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)
