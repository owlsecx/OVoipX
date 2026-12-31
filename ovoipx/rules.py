

from __future__ import annotations
from .deps import Any, Dict, List, Optional, Tuple

# ═══════════════════════════════════════════════════════════════
# RULE CATALOGUE
# ═══════════════════════════════════════════════════════════════
# Each rule: id → (platform, severity, title, cwe, mitre, description, remediation)

_R = Tuple[str, str, str, str, str, str, str]

_RULE_TABLE: List[Tuple[str, _R]] = [
    # ── shared secret rules ────────────────────────────────────
    ("VOIP-SEC-001", ("generic", "critical", "Secret equals the username / extension", "CWE-521", "T1110.001",
        "The account password is identical to (or contains) its own username or extension "
        "number. SIP brute-force tools (sipvicious svcrack, sippts) try this first; the "
        "account is effectively unauthenticated.",
        "Generate a random secret of ≥16 characters per account (e.g. "
        "`openssl rand -base64 18`) and never derive it from the extension.")),
    ("VOIP-SEC-002", ("generic", "high", "Weak, short, numeric or default secret", "CWE-521", "T1110.001",
        "The secret is shorter than 12 characters, purely numeric, a well-known default "
        "(1234, ClueCon, password, admin, …) or has very low character diversity. "
        "Online SIP/AMI/XMPP password guessing succeeds quickly against such values.",
        "Use long random secrets (≥16 chars, mixed classes), enable fail2ban/pike and "
        "rotate any secret that has been weak in production.")),
    ("VOIP-SEC-003", ("generic", "low", "Secret-bearing config file is world-readable", "CWE-732", "T1552.001",
        "A configuration file containing credentials is readable by every local user "
        "(mode o+r). Any local account or compromised service can harvest trunk, AMI or "
        "user passwords.",
        "chmod 640 the file and chown it to root:<service-group> (asterisk, freeswitch, "
        "kamailio, prosody, ejabberd).")),
    # ── Asterisk chan_sip ──────────────────────────────────────
    ("AST-SIP-001", ("asterisk", "high", "chan_sip allowguest=yes (unauthenticated calls)", "CWE-284", "T1496",
        "allowguest=yes lets any unauthenticated INVITE be processed in the general "
        "context. Combined with a context that reaches a trunk this is classic toll fraud.",
        "Set `allowguest=no` in [general] of sip.conf.")),
    ("AST-SIP-002", ("asterisk", "medium", "alwaysauthreject disabled (user enumeration)", "CWE-204", "T1087",
        "With alwaysauthreject=no Asterisk answers differently for valid and invalid "
        "peers (403 vs 404), letting attackers enumerate extensions with svwar.",
        "Set `alwaysauthreject=yes` (chan_sip) / keep default in PJSIP.")),
    ("AST-SIP-003", ("asterisk", "medium", "SIP peer without permit/deny ACL", "CWE-284", "T1110",
        "The peer/friend can register or authenticate from any IP address. ACLs make "
        "stolen or guessed credentials far less useful.",
        "Add `deny=0.0.0.0/0.0.0.0` followed by `permit=<trusted-net>/<mask>` per peer.")),
    ("AST-SIP-004", ("asterisk", "medium", "No TLS transport for SIP signalling", "CWE-319", "T1040",
        "Only UDP/TCP transports are enabled; SIP digest exchanges, caller data and SDP "
        "(including SRTP keys if any) travel in clear text.",
        "Enable `tlsenable=yes`, configure tlscertfile/tlscafile and set `transport=tls` "
        "on peers.")),
    ("AST-SIP-005", ("asterisk", "medium", "Media not encrypted (no SRTP)", "CWE-311", "T1040",
        "encryption=no / media_encryption absent: RTP audio can be captured and replayed "
        "by anyone on path.",
        "Set `encryption=yes` (chan_sip) or `media_encryption=sdes|dtls` (PJSIP) and "
        "require TLS signalling.")),
    ("AST-SIP-006", ("asterisk", "high", "insecure=port,invite / invite (auth bypass)", "CWE-287", "T1078",
        "insecure=invite skips authentication of incoming INVITEs for the peer; anyone "
        "spoofing its address/port can place calls.",
        "Remove `insecure=` and match trunks by IP with strict permit/deny, or use PJSIP "
        "identify sections.")),
    ("AST-SIP-007", ("asterisk", "medium", "Peer or general context is 'default'", "CWE-1188", "T1496",
        "The catch-all 'default' context is used for SIP traffic; it is frequently "
        "populated by sample dialplans with outbound patterns.",
        "Use dedicated contexts (from-internal, from-trunk) and keep [default] empty.")),
    ("AST-SIP-008", ("asterisk", "critical", "autocreatepeer enabled", "CWE-306", "T1078",
        "autocreatepeer=yes creates a peer for any REGISTER without authentication.",
        "Set `autocreatepeer=no`.")),
    ("AST-SIP-009", ("asterisk", "low", "SIP User-Agent / Server header discloses version", "CWE-200", "T1592.002",
        "useragent/sdpowner reveals 'Asterisk PBX <version>', helping attackers pick "
        "exploits and lets scanners fingerprint the PBX.",
        "Set a neutral `useragent=` / `user_agent=` value.")),
    # ── Asterisk PJSIP ─────────────────────────────────────────
    ("AST-PJ-001", ("asterisk", "high", "PJSIP endpoint without auth or identify", "CWE-306", "T1078",
        "An endpoint has neither `auth=` nor a matching identify section; depending on "
        "the transport it may accept calls without credentials.",
        "Attach an auth section (auth=<name>) or an identify section with match=<ip>.")),
    ("AST-PJ-002", ("asterisk", "high", "PJSIP anonymous endpoint defined", "CWE-284", "T1496",
        "An endpoint named 'anonymous' accepts unauthenticated calls into its context.",
        "Remove the anonymous endpoint or point it to a context that only reaches "
        "local DIDs.")),
    ("AST-PJ-003", ("asterisk", "medium", "PJSIP transports without TLS", "CWE-319", "T1040",
        "All type=transport sections use udp/tcp/ws; signalling and digest data are "
        "unencrypted.",
        "Add a `protocol=tls` (or wss) transport with a valid certificate and "
        "method=tlsv1_2 or newer.")),
    ("AST-PJ-004", ("asterisk", "medium", "PJSIP endpoint media_encryption=no", "CWE-311", "T1040",
        "The endpoint does not negotiate SRTP; RTP media is plaintext.",
        "Set `media_encryption=sdes` (with TLS) or `dtls`, and "
        "`media_encryption_optimistic=no`.")),
    ("AST-PJ-005", ("asterisk", "medium", "No PJSIP ACL configured", "CWE-284", "T1110",
        "No type=acl section and no endpoint/contact ACLs — registrations are accepted "
        "from any network.",
        "Add `[acl] type=acl deny=0.0.0.0/0 permit=<trusted>` and contact_deny/permit.")),
    ("AST-PJ-006", ("asterisk", "low", "PJSIP allow_unauthenticated_options enabled", "CWE-204", "T1595.001",
        "Unauthenticated OPTIONS responses help scanners confirm valid endpoints.",
        "Set `allow_unauthenticated_options=no` in the [global] section.")),
    ("AST-PJ-007", ("asterisk", "medium", "PJSIP endpoint accepts too many contacts", "CWE-770", "T1078",
        "max_contacts above 5 lets a stolen credential register many rogue devices "
        "without displacing the legitimate one.",
        "Set `max_contacts=1` (or the smallest needed) with `remove_existing=yes`.")),
    # ── Asterisk dialplan ──────────────────────────────────────
    ("AST-DP-001", ("asterisk", "critical", "Untrusted context reaches outbound trunk (toll fraud)", "CWE-284", "T1496",
        "A context reachable by unauthenticated or external callers (default, "
        "from-external, public, guest/anonymous context) can — directly or via "
        "include => — dial out through a trunk. This is the #1 cause of PBX toll fraud.",
        "Keep inbound contexts limited to explicit DIDs; never `include` outbound "
        "contexts there; require authentication for any context that dials trunks.")),
    ("AST-DP-002", ("asterisk", "critical", "Shell command built from caller-controlled data", "CWE-78", "T1059.004",
        "System()/TrySystem()/SHELL() interpolates ${CALLERID}, ${EXTEN}, SIP headers or "
        "similar caller-controlled variables. A crafted caller ID gives remote code "
        "execution as the asterisk user.",
        "Never pass caller data to a shell; if unavoidable wrap with "
        "${FILTER(0-9,${CALLERID(num)})} and use AGI with argument arrays.")),
    ("AST-DP-003", ("asterisk", "high", "Unfiltered dial pattern sends ${EXTEN} to a trunk", "CWE-20", "T1496",
        "A wide pattern such as _X., _. or _! passes arbitrary digits to a trunk — "
        "international and premium-rate numbers included.",
        "Use explicit national patterns (e.g. _NXXNXXXXXX), block 00/011/premium "
        "prefixes, and strip/validate before Dial().")),
    ("AST-DP-004", ("asterisk", "medium", "Catch-all '_.' pattern", "CWE-1023", "T1496",
        "'_.' also matches the special h, i, t and fax extensions and can create loops "
        "or unexpected routing.",
        "Use `_X.` or `_[0-9+].` and explicit special extensions.")),
    ("AST-DP-005", ("asterisk", "low", "Dialplan writeprotect disabled", "CWE-732", "T1505",
        "writeprotect=no allows 'dialplan save' from the CLI/AMI to rewrite "
        "extensions.conf — an attacker with AMI command access can persist changes.",
        "Set `writeprotect=yes` in [general] of extensions.conf.")),
    ("AST-DP-006", ("asterisk", "medium", "AGI to remote server over plain TCP", "CWE-319", "T1040",
        "agi:// FastAGI requests travel unencrypted and unauthenticated; anyone "
        "impersonating the AGI host controls call flow.",
        "Run FastAGI on localhost or tunnel it over TLS/VPN; restrict the AGI port.")),
    ("AST-DP-007", ("asterisk", "critical", "DISA without password", "CWE-306", "T1496",
        "DISA(no-password,…) hands an outside caller a second dial tone.",
        "Require a DISA password file or remove DISA entirely.")),
    ("AST-DP-008", ("asterisk", "medium", "Dial() without call time limit on trunk", "CWE-770", "T1496",
        "Outbound trunk dial has no L()/S() limit — a fraudulent call can run for hours.",
        "Add `L(3600000)` or `S(7200)` options and set per-peer call-limit/"
        "max channels.")),
    # ── Asterisk AMI ───────────────────────────────────────────
    ("AST-AMI-001", ("asterisk", "high", "AMI listening on all interfaces", "CWE-1327", "T1133",
        "manager.conf enabled=yes with bindaddr 0.0.0.0 (default) exposes TCP/5038 "
        "to the network.",
        "Set `bindaddr=127.0.0.1` or firewall 5038 to management hosts only.")),
    ("AST-AMI-002", ("asterisk", "high", "AMI user without permit/deny", "CWE-284", "T1078",
        "The AMI account can log in from any address.",
        "Add `deny=0.0.0.0/0.0.0.0` and `permit=127.0.0.1/255.255.255.255`.")),
    ("AST-AMI-003", ("asterisk", "high", "AMI user with write=all/system/command/originate", "CWE-250", "T1059",
        "system/command allow shell commands via the CLI; originate allows placing "
        "arbitrary calls (toll fraud); all grants everything.",
        "Grant the least classes needed (e.g. read=call,write=call) and never "
        "system/command to network users.")),
    ("AST-AMI-004", ("asterisk", "medium", "AMI over HTTP (webenabled) enabled", "CWE-319", "T1133",
        "webenabled=yes exposes the manager interface via the HTTP server, often "
        "without TLS.",
        "Set `webenabled=no` unless required, and then only with TLS on loopback.")),
    ("AST-AMI-005", ("asterisk", "medium", "AMI without TLS on a network interface", "CWE-319", "T1040",
        "Credentials and events are sent in clear text over the network.",
        "Enable `tlsenable=yes` with tlsbindaddr, or bind AMI to loopback.")),
    ("AST-AMI-006", ("asterisk", "high", "AMI permit allows any address", "CWE-284", "T1133",
        "permit=0.0.0.0/0.0.0.0 negates any deny rule.",
        "Permit only specific management hosts.")),
    # ── Asterisk HTTP / ARI ────────────────────────────────────
    ("AST-HTTP-001", ("asterisk", "medium", "Asterisk HTTP server exposed without TLS", "CWE-319", "T1133",
        "http.conf enabled=yes on a non-loopback bindaddr and tlsenable not set — "
        "ARI/AMI-over-HTTP credentials cross the network in clear text.",
        "Bind to 127.0.0.1 behind a TLS reverse proxy or enable tlsenable/tlsbindaddr.")),
    ("AST-HTTP-002", ("asterisk", "medium", "ARI password stored in plaintext", "CWE-256", "T1552.001",
        "password_format=plain stores ARI credentials unhashed.",
        "Use `password_format=crypt` with an mkpasswd SHA-512 hash.")),
    ("AST-HTTP-003", ("asterisk", "medium", "ARI allowed_origins wildcard", "CWE-942", "T1189",
        "allowed_origins=* lets any web page drive ARI with a victim's browser "
        "credentials.",
        "List explicit origins only.")),
    # ── FreeSWITCH ─────────────────────────────────────────────
    ("FS-001", ("freeswitch", "critical", "FreeSWITCH default_password=1234", "CWE-1393", "T1078.001",
        "vars.xml still contains the shipped default_password=1234 used by every "
        "sample directory user (1000-1019).",
        "Change default_password to a long random value and give each user its own "
        "password.")),
    ("FS-002", ("freeswitch", "critical", "Event Socket default password ClueCon", "CWE-1393", "T1078.001",
        "mod_event_socket password 'ClueCon' grants full API control including "
        "`system` and `originate`.",
        "Set a long random password in event_socket.conf.xml.")),
    ("FS-003", ("freeswitch", "high", "Event Socket listening on all interfaces", "CWE-1327", "T1133",
        "listen-ip 0.0.0.0 / :: exposes ESL (TCP/8021) to the network.",
        "Use `listen-ip` 127.0.0.1 (or ::1).")),
    ("FS-004", ("freeswitch", "high", "Event Socket without inbound ACL", "CWE-284", "T1133",
        "No apply-inbound-acl param on event_socket — any host reaching the port may "
        "attempt authentication.",
        "Add `<param name=\"apply-inbound-acl\" value=\"loopback.auto\"/>`.")),
    ("FS-005", ("freeswitch", "critical", "Sofia profile does not authenticate calls", "CWE-306", "T1496",
        "auth-calls=false on a SIP profile lets unauthenticated INVITEs reach the "
        "dialplan context of the profile.",
        "Set `auth-calls` true on internal profiles; use ACL-based trunks for "
        "external.")),
    ("FS-006", ("freeswitch", "medium", "Sofia profile without TLS", "CWE-319", "T1040",
        "tls is disabled on the SIP profile; signalling is plaintext.",
        "Set `tls` true, tls-version tlsv1.2 and provide certificates.")),
    ("FS-007", ("freeswitch", "critical", "Sofia accept-blind-reg / accept-blind-auth", "CWE-287", "T1078",
        "accept-blind-reg/auth=true accepts any registration or credential.",
        "Set both to false.")),
    ("FS-008", ("freeswitch", "high", "mod_xml_rpc with default/weak credentials", "CWE-1393", "T1133",
        "xml_rpc.conf.xml uses the sample user/password (freeswitch/works) or no "
        "auth — HTTP API command execution.",
        "Disable mod_xml_rpc or set strong auth-user/auth-pass bound to loopback.")),
    ("FS-009", ("freeswitch", "high", "ACL list with default=\"allow\"", "CWE-284", "T1133",
        "An acl.conf.xml list defaults to allow, so every unmatched address is trusted.",
        "Use default=\"deny\" and add explicit allow nodes.")),
    ("FS-010", ("freeswitch", "medium", "SRTP not mandatory", "CWE-311", "T1040",
        "rtp_secure_media is not set to mandatory; media is negotiated unencrypted.",
        "Set `rtp_secure_media=mandatory:AES_CM_128_HMAC_SHA1_80` in vars.xml.")),
    ("FS-011", ("freeswitch", "medium", "Sofia profile without inbound ACL", "CWE-284", "T1110",
        "No apply-inbound-acl / apply-register-acl on the profile.",
        "Add `apply-inbound-acl` (domains/trunk list) and `apply-register-acl`.")),
    # ── Kamailio / OpenSIPS ────────────────────────────────────
    ("KAM-001", ("kamailio", "high", "No flood protection (pike) loaded", "CWE-770", "T1499.002",
        "Without pike (Kamailio) or pike/ratelimit (OpenSIPS) a single source can "
        "brute-force or flood the proxy unchecked.",
        "loadmodule \"pike.so\", configure sampling_time_unit/reqs_density_per_unit "
        "and call pike_check_req() early in request_route.")),
    ("KAM-002", ("kamailio", "medium", "No rate limiting / ban table", "CWE-770", "T1110",
        "No ratelimit/pipelimit/htable-based ban logic — failed-auth storms are "
        "unbounded.",
        "Load ratelimit or pipelimit and an htable 'ipban' with autoexpire.")),
    ("KAM-003", ("kamailio", "critical", "REGISTER saved without authentication", "CWE-306", "T1078",
        "save(\"location\") is called but no www_authorize/auth_check/"
        "www_authenticate is present — anyone can hijack any AOR.",
        "Call auth_check(\"$fd\", \"subscriber\", \"1\") (Kamailio) or "
        "www_authorize() (OpenSIPS) before save().")),
    ("KAM-004", ("kamailio", "medium", "TLS disabled on SIP proxy", "CWE-319", "T1040",
        "No TLS listener / tls module (enable_tls=no).",
        "Load tls.so (proto_tls for OpenSIPS), add listen=tls:IP:5061 and require "
        "TLS for clients.")),
    ("KAM-005", ("kamailio", "high", "INVITEs not authenticated (open relay)", "CWE-306", "T1496",
        "No proxy_authorize/auth_check/allow_source_address-type check before "
        "relaying — the proxy can be used to route fraudulent calls.",
        "Authenticate requests from local users and check trusted peers via "
        "permissions module.")),
    ("KAM-006", ("kamailio", "low", "No SIP sanity checks", "CWE-20", "T1190",
        "sanity_check()/maxfwd handling missing — malformed messages reach routing "
        "logic.",
        "Load sanity.so and maxfwd.so; call mf_process_maxfwd_header() and "
        "sanity_check().")),
    ("KAM-007", ("kamailio", "low", "Server signature / verbose warnings enabled", "CWE-200", "T1592.002",
        "server_signature=yes or sip_warning=1 discloses version/internal details.",
        "Set server_signature=no, sip_warning=0 and a neutral server_header.")),
    ("KAM-008", ("kamailio", "high", "Management interface exposed (xhttp/jsonrpc/mi_http)", "CWE-306", "T1133",
        "HTTP management RPC modules are loaded without an obvious authentication or "
        "source check.",
        "Bind management to localhost, use jsonrpcs over FIFO/unixsocket, or check "
        "$si against an allowlist.")),
    ("KAM-009", ("kamailio", "high", "Default database credentials", "CWE-1393", "T1078.001",
        "DB URL uses the default kamailiorw/opensipsrw credentials.",
        "Create a dedicated DB user with a strong random password.")),
    ("KAM-010", ("kamailio", "low", "No scanner User-Agent blocking", "CWE-693", "T1595.002",
        "No check for friendly-scanner/sipvicious/sipcli User-Agents.",
        "Drop requests where $ua matches scanner signatures early in request_route.")),
    ("KAM-011", ("kamailio", "low", "Debug logging level too verbose", "CWE-532", "T1005",
        "debug>=3 logs full SIP messages including digest data.",
        "Use debug=2 (or lower) in production.")),
    # ── Prosody ────────────────────────────────────────────────
    ("XMPP-P-001", ("prosody", "high", "Prosody open in-band registration", "CWE-284", "T1136",
        "allow_registration=true lets anyone create accounts (spam/abuse relay).",
        "Set allow_registration=false or use invite-only registration.")),
    ("XMPP-P-002", ("prosody", "high", "c2s encryption not required", "CWE-319", "T1040",
        "c2s_require_encryption=false permits plaintext client sessions.",
        "Set c2s_require_encryption = true.")),
    ("XMPP-P-003", ("prosody", "medium", "s2s certificate authentication disabled", "CWE-295", "T1557",
        "s2s_secure_auth=false accepts remote servers without valid certificates "
        "(dialback only) — enables server spoofing.",
        "Set s2s_secure_auth = true.")),
    ("XMPP-P-004", ("prosody", "high", "Plaintext auth over unencrypted streams", "CWE-523", "T1040",
        "allow_unencrypted_plain_auth=true sends passwords in the clear.",
        "Set allow_unencrypted_plain_auth = false.")),
    ("XMPP-P-005", ("prosody", "high", "Admin console reachable from network", "CWE-1327", "T1133",
        "mod_admin_telnet/admin_shell with console_interfaces on a public address.",
        "Remove admin_telnet; use prosodyctl shell over the local socket.")),
    ("XMPP-P-006", ("prosody", "medium", "Passwords stored in plaintext (internal_plain)", "CWE-256", "T1552.001",
        "authentication=\"internal_plain\" stores user passwords unhashed.",
        "Use authentication = \"internal_hashed\".")),
    ("XMPP-P-007", ("prosody", "medium", "s2s encryption not required", "CWE-319", "T1040",
        "s2s_require_encryption=false allows plaintext federation.",
        "Set s2s_require_encryption = true.")),
    ("XMPP-P-008", ("prosody", "medium", "Weak TLS protocol allowed", "CWE-327", "T1557",
        "ssl.protocol allows sslv3/tlsv1/tlsv1_1.",
        "Use protocol = \"tlsv1_2+\".")),
    ("XMPP-P-009", ("prosody", "medium", "Registration throttling disabled", "CWE-770", "T1136",
        "min_seconds_between_registrations is 0 with registration enabled.",
        "Set min_seconds_between_registrations = 300 or more.")),
    ("XMPP-P-010", ("prosody", "low", "No admins defined", "CWE-1188", "T1078",
        "admins = { } — nobody can manage abuse reports or ad-hoc commands.",
        "Define at least one admin JID on a trusted host.")),
    # ── ejabberd ───────────────────────────────────────────────
    ("XMPP-E-001", ("ejabberd", "high", "ejabberd open registration", "CWE-284", "T1136",
        "mod_register is enabled with access/ip_access allowing all.",
        "Set mod_register access to a restricted rule or remove mod_register.")),
    ("XMPP-E-002", ("ejabberd", "high", "c2s listener does not require STARTTLS", "CWE-319", "T1040",
        "ejabberd_c2s listener lacks starttls_required: true (and tls: true).",
        "Add `starttls_required: true` to every ejabberd_c2s listener.")),
    ("XMPP-E-003", ("ejabberd", "critical", "Over-broad admin access", "CWE-269", "T1078",
        "The admin ACL matches any user (user_regexp / server-wide) or the configure "
        "rule allows all.",
        "Restrict acl.admin.user to explicit JIDs and access_rules.configure to "
        "`allow: admin`.")),
    ("XMPP-E-004", ("ejabberd", "medium", "Passwords stored in plaintext", "CWE-256", "T1552.001",
        "auth_password_format is plain (or unset — plain by default).",
        "Set `auth_password_format: scram` (and auth_scram_hash: sha256).")),
    ("XMPP-E-005", ("ejabberd", "high", "Web admin exposed without TLS", "CWE-319", "T1133",
        "ejabberd_http with /admin handler on a wildcard address without tls: true.",
        "Bind /admin to 127.0.0.1 or enable tls: true on the listener.")),
    ("XMPP-E-006", ("ejabberd", "medium", "s2s STARTTLS not required", "CWE-319", "T1040",
        "s2s_use_starttls is false/optional.",
        "Set `s2s_use_starttls: required`.")),
    ("XMPP-E-007", ("ejabberd", "critical", "API permissions open to everyone", "CWE-306", "T1133",
        "api_permissions grants commands to `who: all` or a 0.0.0.0/0 ip.",
        "Restrict who: to admin and loopback ip, and list commands explicitly.")),
    ("XMPP-E-008", ("ejabberd", "medium", "Registration without CAPTCHA or timeout", "CWE-799", "T1136",
        "Open mod_register without captcha_protected and registration_timeout: infinity.",
        "Enable captcha_protected: true and keep registration_timeout ≥ 600.")),
]

RULES: Dict[str, Dict[str, str]] = {}
for _rid, (_pl, _sv, _ti, _cwe, _mit, _desc, _fix) in _RULE_TABLE:
    RULES[_rid] = {"id": _rid, "platform": _pl, "severity": _sv, "title": _ti,
                   "cwe": _cwe, "mitre": _mit, "description": _desc, "remediation": _fix}

MITRE_NAMES: Dict[str, str] = {
    "T1496": "Resource Hijacking (toll fraud)", "T1110": "Brute Force",
    "T1110.001": "Password Guessing", "T1087": "Account Discovery",
    "T1040": "Network Sniffing", "T1078": "Valid Accounts",
    "T1078.001": "Default Accounts", "T1133": "External Remote Services",
    "T1059": "Command and Scripting Interpreter", "T1059.004": "Unix Shell",
    "T1552.001": "Credentials In Files", "T1592.002": "Gather Victim Host Info: Software",
    "T1595.001": "Scanning IP Blocks", "T1595.002": "Vulnerability Scanning",
    "T1505": "Server Software Component", "T1499.002": "Service Exhaustion Flood",
    "T1190": "Exploit Public-Facing Application", "T1005": "Data from Local System",
    "T1136": "Create Account", "T1557": "Adversary-in-the-Middle",
    "T1189": "Drive-by Compromise",
}

def finding(rule_id: str, path: str, line: int, evidence: str,
            detail: str = "", platform: Optional[str] = None,
            severity: Optional[str] = None) -> Dict[str, Any]:
    r = RULES[rule_id]
    return {
        "rule": rule_id,
        "platform": platform or r["platform"],
        "severity": severity or r["severity"],
        "title": r["title"],
        "file": str(path),
        "line": int(line or 0),
        "evidence": evidence[:200],
        "detail": detail,
        "cwe": r["cwe"],
        "mitre": r["mitre"],
        "remediation": r["remediation"],
    }
