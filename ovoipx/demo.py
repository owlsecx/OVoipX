

from __future__ import annotations
from .deps import Dict, List, Path, os, re, shutil, tempfile
from .discovery import Target, audit_targets
from .export import EXPORTERS
from .finding_model import sev_at_least
from .render import render_summary
from .rules import RULES
from .templates import TEMPLATES, render_template
from .ui import C, color, err, info, ok, print_header, section, table, warn

# ═══════════════════════════════════════════════════════════════
# DEMO / SELF-TEST CORPUS
# ═══════════════════════════════════════════════════════════════

_WEAK_FILES: Dict[str, str] = {
    "asterisk/sip.conf": """[general]
context=default
allowguest=yes
alwaysauthreject=no
autocreatepeer=yes
useragent=Asterisk PBX 16.2.1
transport=udp

[1001]
type=friend
host=dynamic
secret=1001
context=default

[trunk-itsp]
type=peer
host=sip.itsp.example
secret=letmein
insecure=port,invite
context=from-trunk
""",
    "asterisk/pjsip.conf": """[global]
type=global
allow_unauthenticated_options=yes

[transport-udp]
type=transport
protocol=udp
bind=0.0.0.0

[anonymous]
type=endpoint
context=from-external

[2001]
type=endpoint
context=from-internal
aors=2001
media_encryption=no

[2001]
type=aor
max_contacts=20

[2002]
type=endpoint
context=from-internal
auth=2002-auth

[2002-auth]
type=auth
auth_type=userpass
username=2002
password=Passw0rd
""",
    "asterisk/extensions.conf": """[general]
static=yes
writeprotect=no

[default]
include => outbound

[from-external]
exten => _X.,1,System(/usr/local/bin/notify.sh ${CALLERID(num)})
exten => s,1,DISA(no-password,from-internal)
exten => _.,1,AGI(agi://10.9.9.9/route)
include => from-internal

[from-internal]
exten => _X.,1,Dial(PJSIP/${EXTEN}@itsp,60)

[outbound]
exten => _X.,1,Dial(SIP/trunk-itsp/${EXTEN})
""",
    "asterisk/manager.conf": """[general]
enabled=yes
webenabled=yes
port=5038

[admin]
secret=amp111
read=all
write=all

[remote]
secret=Zx9!qLm2#pRt7vWs
permit=0.0.0.0/0.0.0.0
write=system,originate
""",
    "asterisk/http.conf": """[general]
enabled=yes
bindaddr=0.0.0.0
bindport=8088
""",
    "asterisk/ari.conf": """[general]
enabled=yes
allowed_origins=*

[ari]
type=user
password=ari
password_format=plain
""",
    "freeswitch/vars.xml": """<include>
  <X-PRE-PROCESS cmd="set" data="default_password=1234"/>
  <X-PRE-PROCESS cmd="set" data="domain=$${local_ip_v4}"/>
</include>
""",
    "freeswitch/autoload_configs/event_socket.conf.xml": """<configuration name="event_socket.conf">
  <settings>
    <param name="listen-ip" value="0.0.0.0"/>
    <param name="listen-port" value="8021"/>
    <param name="password" value="ClueCon"/>
  </settings>
</configuration>
""",
    "freeswitch/autoload_configs/acl.conf.xml": """<configuration name="acl.conf">
  <network-lists>
    <list name="trunks" default="allow">
      <node type="deny" cidr="192.0.2.0/24"/>
    </list>
  </network-lists>
</configuration>
""",
    "freeswitch/autoload_configs/xml_rpc.conf.xml": """<configuration name="xml_rpc.conf">
  <settings>
    <param name="http-port" value="8080"/>
    <param name="auth-realm" value="freeswitch"/>
    <param name="auth-user" value="freeswitch"/>
    <param name="auth-pass" value="works"/>
  </settings>
</configuration>
""",
    "freeswitch/sip_profiles/external.xml": """<profile name="external">
  <settings>
    <param name="auth-calls" value="false"/>
    <param name="accept-blind-reg" value="true"/>
    <param name="tls" value="false"/>
  </settings>
</profile>
""",
    "freeswitch/directory/default/1000.xml": """<include>
  <user id="1000">
    <params>
      <param name="password" value="$${default_password}"/>
    </params>
  </user>
  <user id="1001">
    <params>
      <param name="password" value="1001"/>
    </params>
  </user>
</include>
""",
    "kamailio/kamailio.cfg": """#!KAMAILIO
#!define DBURL "mysql://kamailio:kamailiorw@localhost/kamailio"
debug=4
server_signature=yes
sip_warning=1
enable_tls=no
listen=udp:0.0.0.0:5060
loadmodule "tm.so"
loadmodule "sl.so"
loadmodule "usrloc.so"
loadmodule "registrar.so"
loadmodule "xhttp.so"
loadmodule "jsonrpcs.so"
modparam("usrloc", "db_url", "mysql://kamailio:kamailiorw@localhost/kamailio")
request_route {
    if (is_method("REGISTER")) { save("location"); exit; }
    t_relay();
}
""",
    "xmpp/prosody.cfg.lua": """-- intentionally weak demo configuration
admins = { }
modules_enabled = { "roster"; "saslauth"; "register"; "admin_telnet" }
console_interfaces = { "0.0.0.0" }
allow_registration = true
min_seconds_between_registrations = 0
c2s_require_encryption = false
s2s_require_encryption = false
s2s_secure_auth = false
allow_unencrypted_plain_auth = true
authentication = "internal_plain"
ssl = { protocol = "sslv23" }
VirtualHost "example.org"
""",
    "xmpp/ejabberd.yml": """hosts:
  - example.org
registration_timeout: infinity
s2s_use_starttls: optional
sql_password: "hunter2"
listen:
  -
    port: 5222
    ip: "::"
    module: ejabberd_c2s
    starttls: true
  -
    port: 5280
    ip: "0.0.0.0"
    module: ejabberd_http
    request_handlers:
      "/admin": ejabberd_web_admin
acl:
  admin:
    user_regexp: ""
access_rules:
  configure:
    allow: admin
  register:
    allow: all
api_permissions:
  "public commands":
    who: all
    what: "*"
modules:
  mod_register:
    ip_access: all
""",
}

# Secrets that must never appear in any rendered output
_DEMO_SECRETS = ["letmein", "Passw0rd", "amp111", "Zx9!qLm2#pRt7vWs", "hunter2"]

def _write_corpus(base: Path, files: Dict[str, str], mode: int) -> None:
    for rel, content in files.items():
        p = base / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
        os.chmod(p, mode)

def _hardened_corpus() -> Dict[str, str]:
    out: Dict[str, str] = {}
    for name, (kind, _tpl) in TEMPLATES.items():
        folder = {"asterisk": "asterisk", "freeswitch": "freeswitch",
                  "kamailio": "kamailio", "xmpp": "xmpp"}[kind]
        out[f"{folder}/{name}"] = render_template(name)
    return out

def _corpus_targets(base: Path) -> List[Target]:
    return [("asterisk", str(base / "asterisk")), ("freeswitch", str(base / "freeswitch")),
            ("kamailio", str(base / "kamailio" / "kamailio.cfg")),
            ("xmpp", str(base / "xmpp" / "prosody.cfg.lua")),
            ("xmpp", str(base / "xmpp" / "ejabberd.yml"))]

def run_demo(verbose: bool = True) -> int:
    """Self-test: weak corpus must trigger every rule; hardened corpus ≈ clean."""
    tmp = Path(tempfile.mkdtemp(prefix="ovoipx-demo-"))
    rc = 0
    try:
        weak, hard = tmp / "weak", tmp / "hardened"
        _write_corpus(weak, _WEAK_FILES, 0o644)
        hard_files = _hardened_corpus()
        _write_corpus(hard, hard_files, 0o640)
        rep_w = audit_targets(_corpus_targets(weak))
        rep_h = audit_targets(_corpus_targets(hard))
        hit = {f["rule"] for f in rep_w["findings"]}
        expected = set(RULES)
        missed = sorted(expected - hit)
        hard_bad = [f for f in rep_h["findings"] if sev_at_least(f["severity"], "medium")]
        rendered = "".join(fn(r) for r in (rep_w, rep_h) for fn, _e in EXPORTERS.values())
        hard_secret_vals = re.findall(r"(?:secret|password|auth-pass|default_password)[=\"\s]+(?:value=\")?([A-Za-z0-9_.\-]{20,})",
                                      "\n".join(hard_files.values()))
        leaked = [s for s in _DEMO_SECRETS + hard_secret_vals if s in rendered]
        if verbose:
            print_header("OVoipX self-test demo")
            info(f"Temporary corpus: {tmp}")
            section("Weak corpus")
            render_summary(rep_w)
            section("Hardened corpus")
            render_summary(rep_h)
            section("Verification")
            table(["Check", "Result"], [
                ["Rules expected", str(len(expected))],
                ["Rules detected on weak set", f"{len(expected & hit)}/{len(expected)}"],
                ["Missed rules", ", ".join(missed) or color("none", C.GREEN)],
                ["Hardened medium+ findings", str(len(hard_bad))],
                ["Hardened score / grade", f"{rep_h['score']} / {rep_h['grade']}"],
                ["Weak score / grade", f"{rep_w['score']} / {rep_w['grade']}"],
                ["Secrets leaked in exports", str(len(leaked))],
            ])
            for f in hard_bad:
                warn(f"hardened: {f['rule']} {f['evidence']}")
        if missed or hard_bad:
            rc = 3
        if leaked:
            rc = 3
        if verbose:
            if rc == 0:
                ok("Demo passed — all detections confirmed, hardened set clean, no secrets leaked.")
            else:
                err("Demo FAILED — see verification table above.")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
        if verbose:
            info("Temporary files removed.")
    return rc
