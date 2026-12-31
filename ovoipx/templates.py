

from __future__ import annotations
from .deps import Dict, Tuple, _secrets
from .secrets import _entropy_classes

# ═══════════════════════════════════════════════════════════════
# HARDENED TEMPLATES
# ═══════════════════════════════════════════════════════════════

def _rand_secret(n: int = 24) -> str:
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789-_."
    while True:
        s = "".join(_secrets.choice(alphabet) for _ in range(n))
        if _entropy_classes(s) >= 3:
            return s

def _fill(tpl: str) -> str:
    """Replace @@SECRET@@ placeholders with fresh random secrets."""
    while "@@SECRET@@" in tpl:
        tpl = tpl.replace("@@SECRET@@", _rand_secret(), 1)
    while "@@HASH@@" in tpl:
        tpl = tpl.replace("@@HASH@@", "$6$" + _rand_secret(16) + "$" + _rand_secret(86), 1)
    return tpl

TEMPLATES: Dict[str, Tuple[str, str]] = {
    "sip.conf": ("asterisk", """; OVoipX hardened chan_sip baseline (prefer PJSIP for new builds)
[general]
context=from-unauth            ; dead-end context for anything unauthenticated
allowguest=no
alwaysauthreject=yes
autocreatepeer=no
useragent=PBX
tlsenable=yes
tlsbindaddr=0.0.0.0:5061
tlscertfile=/etc/asterisk/keys/asterisk.pem
tlscafile=/etc/asterisk/keys/ca.crt
tlsclientmethod=tlsv1_2
transport=tls
encryption=yes

[6001]
type=friend
host=dynamic
defaultuser=6001
secret=@@SECRET@@
context=from-internal
transport=tls
encryption=yes
call-limit=2
deny=0.0.0.0/0.0.0.0
permit=10.0.0.0/255.0.0.0
"""),
    "pjsip.conf": ("asterisk", """; OVoipX hardened PJSIP baseline
[global]
type=global
user_agent=PBX
allow_unauthenticated_options=no

[transport-tls]
type=transport
protocol=tls
bind=0.0.0.0:5061
cert_file=/etc/asterisk/keys/asterisk.crt
priv_key_file=/etc/asterisk/keys/asterisk.key
method=tlsv1_2

[acl]
type=acl
deny=0.0.0.0/0.0.0.0
permit=10.0.0.0/255.0.0.0

[6002]
type=endpoint
transport=transport-tls
context=from-internal
disallow=all
allow=opus,g722
auth=6002-auth
aors=6002
media_encryption=sdes
media_encryption_optimistic=no

[6002-auth]
type=auth
auth_type=userpass
username=6002
password=@@SECRET@@

[6002]
type=aor
max_contacts=1
remove_existing=yes
"""),
    "extensions.conf": ("asterisk", """; OVoipX hardened dialplan skeleton
[general]
static=yes
writeprotect=yes
autofallthrough=yes

[from-unauth]
exten => _X.,1,Hangup(21)

[from-trunk]
; only explicit DIDs — never include outbound contexts here
exten => 15551234567,1,Dial(PJSIP/6002,30)

[from-internal]
include => outbound
exten => _6XXX,1,Dial(PJSIP/${EXTEN},30)

[outbound]
; explicit national pattern, time-limited
exten => _1NXXNXXXXXX,1,Dial(PJSIP/${EXTEN}@itsp,60,L(3600000))
"""),
    "manager.conf": ("asterisk", """; OVoipX hardened AMI
[general]
enabled=yes
port=5038
bindaddr=127.0.0.1
webenabled=no
displayconnects=yes

[monitor]
secret=@@SECRET@@
deny=0.0.0.0/0.0.0.0
permit=127.0.0.1/255.255.255.255
read=call,cdr
write=call
"""),
    "http.conf": ("asterisk", """; OVoipX hardened HTTP (put a TLS reverse proxy in front)
[general]
enabled=yes
bindaddr=127.0.0.1
bindport=8088
"""),
    "ari.conf": ("asterisk", """; OVoipX hardened ARI
[general]
enabled=yes
allowed_origins=https://pbx.example.org

[ariapp]
type=user
read_only=no
password_format=crypt
password=@@HASH@@
"""),
    "vars.xml": ("freeswitch", """<include>
  <!-- OVoipX hardened FreeSWITCH vars -->
  <X-PRE-PROCESS cmd="set" data="default_password=@@SECRET@@"/>
  <X-PRE-PROCESS cmd="set" data="rtp_secure_media=mandatory:AES_CM_128_HMAC_SHA1_80"/>
  <X-PRE-PROCESS cmd="set" data="sip_tls_version=tlsv1.2"/>
</include>
"""),
    "autoload_configs/event_socket.conf.xml": ("freeswitch", """<configuration name="event_socket.conf" description="Socket Client">
  <settings>
    <param name="nat-map" value="false"/>
    <param name="listen-ip" value="127.0.0.1"/>
    <param name="listen-port" value="8021"/>
    <param name="password" value="@@SECRET@@"/>
    <param name="apply-inbound-acl" value="loopback.auto"/>
  </settings>
</configuration>
"""),
    "autoload_configs/acl.conf.xml": ("freeswitch", """<configuration name="acl.conf" description="Network Lists">
  <network-lists>
    <list name="domains" default="deny">
      <node type="allow" domain="$${domain}"/>
    </list>
    <list name="trunks" default="deny">
      <node type="allow" cidr="203.0.113.10/32"/>
    </list>
  </network-lists>
</configuration>
"""),
    "sip_profiles/internal.xml": ("freeswitch", """<profile name="internal">
  <settings>
    <param name="auth-calls" value="true"/>
    <param name="accept-blind-reg" value="false"/>
    <param name="accept-blind-auth" value="false"/>
    <param name="apply-inbound-acl" value="domains"/>
    <param name="apply-register-acl" value="domains"/>
    <param name="tls" value="true"/>
    <param name="tls-only" value="true"/>
    <param name="tls-version" value="tlsv1.2"/>
  </settings>
</profile>
"""),
    "directory/default/1000.xml": ("freeswitch", """<include>
  <user id="1000">
    <params>
      <param name="password" value="@@SECRET@@"/>
      <param name="vm-password" value="@@SECRET@@"/>
    </params>
  </user>
</include>
"""),
    "kamailio.cfg": ("kamailio", """#!KAMAILIO
# OVoipX hardened Kamailio skeleton
#!define WITH_TLS
debug=2
log_stderror=no
server_signature=no
sip_warning=0
listen=tls:0.0.0.0:5061

loadmodule "tm.so"
loadmodule "sl.so"
loadmodule "rr.so"
loadmodule "maxfwd.so"
loadmodule "sanity.so"
loadmodule "pike.so"
loadmodule "htable.so"
loadmodule "pipelimit.so"
loadmodule "auth.so"
loadmodule "auth_db.so"
loadmodule "usrloc.so"
loadmodule "registrar.so"
#!ifdef WITH_TLS
loadmodule "tls.so"
#!endif

modparam("auth_db", "db_url", "mysql://kamsvc:@@SECRET@@@127.0.0.1/kamailio")
modparam("htable", "htable", "ipban=>size=8;autoexpire=300;")
modparam("pike", "sampling_time_unit", 2)
modparam("pike", "reqs_density_per_unit", 16)

request_route {
    if (!mf_process_maxfwd_header("10")) { sl_send_reply("483", "Too Many Hops"); exit; }
    if (!sanity_check("17895", "7")) { exit; }
    if ($ua =~ "friendly-scanner|sipvicious|sipcli|VaxSIPUserAgent") { exit; }
    if ($sht(ipban=>$si) != $null) { exit; }
    if (!pike_check_req()) { $sht(ipban=>$si) = 1; exit; }
    if (is_method("REGISTER")) {
        if (!auth_check("$fd", "subscriber", "1")) { auth_challenge("$fd", "0"); exit; }
        save("location");
        exit;
    }
    if (!auth_check("$fd", "subscriber", "1")) { auth_challenge("$fd", "0"); exit; }
    t_relay();
}
"""),
    "prosody.cfg.lua": ("xmpp", """-- OVoipX hardened Prosody baseline
admins = { "admin@example.org" }
modules_enabled = {
    "roster"; "saslauth"; "tls"; "dialback"; "disco"; "carbons"; "pep";
    "blocklist"; "vcard4"; "ping"; "posix"; "admin_shell";
}
allow_registration = false
c2s_require_encryption = true
s2s_require_encryption = true
s2s_secure_auth = true
allow_unencrypted_plain_auth = false
authentication = "internal_hashed"
ssl = { protocol = "tlsv1_2+" }

VirtualHost "example.org"
"""),
    "ejabberd.yml": ("xmpp", """# OVoipX hardened ejabberd baseline
hosts:
  - example.org
loglevel: info
auth_password_format: scram
auth_scram_hash: sha256
s2s_use_starttls: required
listen:
  -
    port: 5222
    ip: "::"
    module: ejabberd_c2s
    starttls_required: true
    max_stanza_size: 262144
  -
    port: 5280
    ip: "127.0.0.1"
    module: ejabberd_http
    tls: true
    request_handlers:
      /admin: ejabberd_web_admin
acl:
  admin:
    user:
      - "admin@example.org"
  loopback:
    ip:
      - 127.0.0.0/8
access_rules:
  configure:
    allow: admin
  register:
    deny: all
api_permissions:
  "admin access":
    who: admin
    what:
      - "*"
modules:
  mod_register:
    access: register
    captcha_protected: true
"""),
}

def render_template(name: str) -> str:
    return _fill(TEMPLATES[name][1])
