#!/bin/bash
# Disposable GitHub-hosted runner only. No external network from any peer.
set -euo pipefail
[ "${GITHUB_ACTIONS:-}" = true ] && [ "${RUNNER_ENVIRONMENT:-}" = github-hosted ]
[ "$(id -u)" = 0 ]
client="$1"; server="$2"; module="$3"; fixture=$(mktemp -d /root/rwx-netbird-lifecycle.XXXXXXXX)
chmod 700 "$fixture"
origin=https://mesh.example.net
fixed=8.8.4.4
mgmt=rwx-nb-mgmt; p1=rwx-nb-p1; p2=rwx-nb-p2
cleanup() {
  for unit in rwx-nb-p1.service rwx-nb-p2.service; do systemctl stop "$unit" >/dev/null 2>&1 || true; rm -f "/run/systemd/system/$unit"; rm -rf "/etc/systemd/system/$unit.d"; done
  systemctl daemon-reload >/dev/null 2>&1 || true
  for ns in "$p1" "$p2" "$mgmt"; do
    for pid in $(ip netns pids "$ns" 2>/dev/null || true); do kill "$pid" 2>/dev/null || true; done
    ip netns del "$ns" 2>/dev/null || true
    rm -rf "/etc/netns/$ns"
  done
}
trap cleanup EXIT
modprobe tun
test -c /dev/net/tun
modprobe wireguard || true
for ns in "$mgmt" "$p1" "$p2"; do
  ip netns add "$ns"; ip -n "$ns" link set lo up
  install -d "/etc/netns/$ns"
  printf '127.0.0.1 localhost\n127.0.0.2 mesh.example.net\n' > "/etc/netns/$ns/hosts"
  printf 'nameserver 127.0.0.1\noptions attempts:1 timeout:1\n' > "/etc/netns/$ns/resolv.conf"
done
# Management namespace has zero external uplinks/default routes and does not
# forward peer traffic. The peers can reach ONLY the isolated manager links.
ip -n "$mgmt" address add "$fixed/32" dev lo
ip netns exec "$mgmt" sysctl -q -w net.ipv4.ip_forward=0
ip link add rwxm1 type veth peer name rwxp1; ip link set rwxm1 netns "$mgmt"; ip link set rwxp1 netns "$p1"
ip link add rwxm2 type veth peer name rwxp2; ip link set rwxm2 netns "$mgmt"; ip link set rwxp2 netns "$p2"
ip -n "$mgmt" address add 192.0.2.1/30 dev rwxm1; ip -n "$mgmt" link set rwxm1 up
ip -n "$mgmt" address add 192.0.2.5/30 dev rwxm2; ip -n "$mgmt" link set rwxm2 up
ip -n "$p1" link set rwxp1 name eth0; ip -n "$p1" address add 192.0.2.2/30 dev eth0; ip -n "$p1" link set eth0 up; ip -n "$p1" route add default via 192.0.2.1
ip -n "$p2" link set rwxp2 name eth0; ip -n "$p2" address add 192.0.2.6/30 dev eth0; ip -n "$p2" link set eth0 up; ip -n "$p2" route add default via 192.0.2.5
test -z "$(ip -n "$mgmt" route show default)"
! ip -n "$mgmt" route get 1.1.1.1
# Only inside the manager namespace the public-form fixture IP is local.
printf '127.0.0.1 localhost\n%s mesh.example.net\n' "$fixed" > "/etc/netns/$mgmt/hosts"
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=RWX-LIFECYCLE-CA -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign,cRLSign' -keyout "$fixture/ca.key" -out "$fixture/ca.crt" >/dev/null 2>&1
certificate() {
  name="$1"; prefix="$2"
  openssl req -new -newkey rsa:2048 -nodes -subj "/CN=$name" -keyout "$fixture/$prefix.key" -out "$fixture/$prefix.csr" >/dev/null 2>&1
  printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nsubjectAltName=DNS:%s\nextendedKeyUsage=serverAuth\n' "$name" > "$fixture/$prefix.ext"
  openssl x509 -req -in "$fixture/$prefix.csr" -CA "$fixture/ca.crt" -CAkey "$fixture/ca.key" -CAcreateserial -days 2 -extfile "$fixture/$prefix.ext" -out "$fixture/$prefix.crt" >/dev/null 2>&1
}
certificate mesh.example.net server
certificate wrong.example.net wrong
mkdir "$fixture/data"
cat > "$fixture/manager.yaml" <<EOF
server:
  listenAddress: "$fixed:443"
  exposedAddress: "$origin:443"
  tls:
    certFile: "$fixture/server.crt"
    keyFile: "$fixture/server.key"
  stunPorts: [3478]
  metricsPort: 9090
  healthcheckAddress: "127.0.0.1:9000"
  logLevel: "info"
  logFile: "console"
  disableAnonymousMetrics: true
  disableGeoliteUpdate: true
  authSecret: "$(openssl rand -base64 32 | tr -d '=')"
  dataDir: "$fixture/data"
  auth:
    issuer: "$origin/oauth2"
    signKeyRefreshEnabled: true
    sessionCookieEncryptionKey: "$(openssl rand -base64 32)"
    dashboardRedirectURIs:
      - "$origin/nb-auth"
      - "$origin/nb-silent-auth"
    cliRedirectURIs:
      - "http://localhost:53000/"
  store:
    engine: "sqlite"
    encryptionKey: "$(openssl rand -base64 32)"
EOF
server_start() {
  cfg="$1"
  ip netns exec "$mgmt" env SSL_CERT_FILE="$fixture/ca.crt" NB_SETUP_PAT_ENABLED=true NB_DISABLE_GEOLOCATION=true "$server" --config "$cfg" >>"$fixture/manager.log" 2>&1 &
  server_pid=$!
}
server_stop() { kill "$server_pid" 2>/dev/null || true; wait "$server_pid" 2>/dev/null || true; }
manager_health() {
  for _ in $(seq 1 45); do
    ip netns exec "$mgmt" curl --noproxy '*' --cacert "$fixture/ca.crt" -fsS --max-time 2 "$origin/oauth2/.well-known/openid-configuration" >/dev/null 2>&1 && return 0
    sleep 2
  done
  return 1
}
server_start "$fixture/manager.yaml"
if ! manager_health; then
  echo ACTUAL_MANAGER_TLS_BOOT_FAILED
  if kill -0 "$server_pid" 2>/dev/null; then echo MANAGER_PROCESS_RUNNING; else
    wait "$server_pid" || printf 'MANAGER_PROCESS_EXIT %s\n' "$?"
  fi
  ip netns exec "$mgmt" ss -H -lnt | awk '{print "MANAGER_LISTENER",$4}'
  ip netns exec "$mgmt" getent hosts mesh.example.net || true
  ip netns exec "$mgmt" curl --noproxy '*' --cacert "$fixture/ca.crt" --resolve "mesh.example.net:443:$fixed" -sS -o /dev/null --max-time 5 -w 'MANAGER_EXPLICIT_TLS_HTTP_STATUS %{http_code}\n' "$origin/oauth2/.well-known/openid-configuration" || true
  python3 - "$fixture" <<'PY'
import re,sys
from pathlib import Path
p=Path(sys.argv[1]); config=(p/'manager.yaml').read_text()
secrets=re.findall(r'^\s*(?:authSecret|sessionCookieEncryptionKey|encryptionKey):\s*"([^"]+)"',config,re.M)
lines=(p/'manager.log').read_text(errors='replace').splitlines()
for line in lines[-80:]:
    lower=line.lower()
    if not any(t in lower for t in ('error','fatal','panic','failed','permission','certificate','listen','bind','invalid','issuer','sqlite','no such','not found','tls')):continue
    for secret in secrets:line=line.replace(secret,'[REDACTED]')
    line=re.sub(r'(?i)(token|password|secret|authorization|setup.?key)\s*[:=]\s*[^\s,;]+',r'\1=[REDACTED]',line)
    line=re.sub(r'[A-Za-z0-9+/_=-]{28,}','[REDACTED-LONG]',line)
    print('MANAGER_START_DIAGNOSTIC',line[:350])
PY
  exit 1
fi
echo ACTUAL_PINNED_STOCK_COMBINED_MANAGER_TLS_BOOT_PASS
for peer in "$p1" "$p2"; do
  mkdir -p "$fixture/$peer"/{etc,state,logs,home,run}
  chmod -R go-rwx "$fixture/$peer"
done
mkdir -p /etc/netbird /var/lib/netbird /var/log/netbird
systemctl stop netbird.service
install -d -m 700 "$fixture/artifacts"
install -m700 "$client" "$fixture/artifacts/netbird"
cat > "$fixture/runtime.py" <<'PY'
import sys,subprocess
from pathlib import Path
sys.path.insert(0,sys.argv[1]);import ops_netbird_fixed_runtime as rt
p=Path(sys.argv[2]);name,action=sys.argv[3:5];d=p/name
paths=rt.RuntimePaths(marker=str(d/"owned"/"install-v1"),fixed=str(d/"owned"/"fixed"),artifact=str(p/"artifacts"/"netbird"),socket=str(d/"run"/"netbird.sock"),service=name+".service",dropin="/etc/systemd/system/"+name+".service.d/99-rwx-fixed-origin.conf",network_namespace="/run/netns/"+name,ca_file=str(p/"ca.crt"))
origin="https://mesh.example.net";pin="8.8.4.4";op="a"*32
if action=="preflight": script=rt.preflight_script(origin,pin,op,paths,True)
elif action=="activate": script=rt.activation_script(origin,pin,op,paths)
elif action=="join":
    script=rt.join_script(origin,pin,op,(d/"setup.key").read_text(),name,paths)
    # Diagnostic run only: preserve commands, limits, and exit status. Never
    # print the script, setup key, profile content, or raw CLI output.
    owned=rt._owned_runtime();verify=rt._verify_active()
    assert script.count(owned)==1 and script.count(verify)==1
    script=script.replace(owned,owned+"printf 'JOIN_OWNERSHIP_PASS\\n'\n",1)
    script=script.replace(verify,verify+"printf 'JOIN_RUNTIME_VERIFY_PASS\\n'\n",1)
    before='d="$fixed/key-$op"'
    assert script.count(before)==1
    script=script.replace(before,"printf 'JOIN_DISCONNECTED_STATUS_PASS\\n'\n"+before,1)
    cli=' >/dev/null 2>&1\nprintf \'FIXED_JOIN_SUBMITTED'
    assert script.count(cli)==1
    category=r'''
rc=$?
printf 'JOIN_CLI_EXIT %s\n' "$rc"
python3 - "$d/cli.out" <<'RWX_JOIN_CLASS'
import sys
from pathlib import Path
s=Path(sys.argv[1]).read_text(errors='replace').lower()
groups={
  'flag':('unknown flag','unknown shorthand flag','invalid argument'),
  'current_user':('get current user','current requires','invoking user','unknown user'),
  'active_profile':('get active profile','active profile state','profile not found','profile does not exist'),
  'profile_access':('profile ownership','profile access','profile owner','permission denied','not authorized'),
  'daemon_rpc':('unable to get daemon status','daemon connect','call service','rpc error','connection refused'),
  'settings':('refused the settings update','setconfig','set config','failedprecondition'),
  'key':('get setup key','setup key','setup-key'),
  'login':('daemon up failed','login failed','login backoff','authentication'),
  'origin':('fixed origin','unapproved','rwx_nb_fixed','fixed host','fixed ip'),
  'tls':('certificate','x509','tls handshake'),
  'dns':('no such host','lookup','dns'),
  'network':('no route','network is unreachable','operation not permitted'),
  'config':('failed to get config','config directory','failed to read','failed to write'),
  'timeout':('deadline exceeded','timed out'),
}
for label,terms in groups.items():
    count=sum(s.count(t) for t in terms)
    if count:print('JOIN_CLI_ERROR_CLASS',label,count)
print('JOIN_CLI_OUTPUT_PRESENT',bool(s))
RWX_JOIN_CLASS
exit "$rc"
'''
    script=script.replace(cli,' >"$d/cli.out" 2>&1 || {\n'+category+'}\nprintf \'FIXED_JOIN_SUBMITTED',1)
elif action=="rollback": script=rt.rollback_script(origin,pin,op,paths)
else:raise SystemExit(2)
def state_snapshot(root):
    import hashlib
    h=hashlib.sha256()
    for path in sorted(Path(root).rglob('*')):
        if path.is_file() and not path.is_symlink() and path.stat().st_size<1048576:
            h.update(str(path.relative_to(root)).encode());h.update(path.read_bytes())
    return h.digest()
if action=="join":
    check_paths=('/etc/netbird','/var/lib/netbird',paths.fixed+'/etc',paths.fixed+'/state')
    snapshots=[state_snapshot(x) for x in check_paths]
result=subprocess.run(["/bin/sh","-s"],input=script,text=True,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=90)
if action=="join":
    for label,check,previous in zip(('global_etc','global_state','private_etc','private_state'),check_paths,snapshots):
        print('JOIN_PROFILE_STATE_UNCHANGED',label,state_snapshot(check)==previous)
print(result.stdout.strip())
if result.returncode:raise SystemExit(result.returncode)
PY
runtime() { python3 "$fixture/runtime.py" "$module" "$fixture" "$@"; }
# API setup and query from inside manager namespace. No tokens or keys stdout.
cat > "$fixture/api.py" <<'PY'
import os,sys,json,secrets,urllib.request
from pathlib import Path
p=Path(sys.argv[1]); op=sys.argv[2]; origin='https://mesh.example.net'
os.environ['SSL_CERT_FILE']=str(p/'ca.crt')
import ssl
ctx=ssl.create_default_context(cafile=str(p/'ca.crt'))
opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPSHandler(context=ctx))
def api(path,body=None,token=None):
    headers={'Content-Type':'application/json'}
    if token:headers['Authorization']='Token '+token
    req=urllib.request.Request(origin+path,data=json.dumps(body).encode() if body is not None else None,headers=headers)
    with opener.open(req,timeout=10) as r:return json.load(r)
if op=='setup':
    tok=api('/api/setup',{'email':'rwx-qual@example.test','name':'Qualification','password':secrets.token_urlsafe(32),'create_pat':True,'pat_expire_in':1})['personal_access_token']
    f=p/'token';f.write_text(tok);f.chmod(0o600)
    for peer in ('rwx-nb-p1','rwx-nb-p2'):
        key=api('/api/setup-keys',{'name':peer,'type':'one-off','expires_in':86400,'auto_groups':[],'usage_limit':1},tok)['key']
        f=p/peer/'setup.key';f.write_text(key);f.chmod(0o600)
elif op=='peers':
    peers=api('/api/peers',token=(p/'token').read_text())
    print(json.dumps([{k:r.get(k) for k in ('id','name','hostname','ip','connected')} for r in peers],sort_keys=True))
else:raise SystemExit(1)
PY
ip netns exec "$mgmt" python3 "$fixture/api.py" "$fixture" setup
cat > "$fixture/peer-run.sh" <<'SH'
#!/bin/bash
set -euo pipefail
p="$1"; bin="$2"; ca="$3"; shift 3
mount --bind "$p/etc" /etc/netbird
mount --bind "$p/state" /var/lib/netbird
mount --bind "$p/logs" /var/log/netbird
export HOME="$p/home" SSL_CERT_FILE="$ca" RWX_NB_FIXED_HOST=mesh.example.net RWX_NB_FIXED_IP=8.8.4.4 NB_FORCE_RELAY=true
exec "$bin" --daemon-addr "unix://$p/run/netbird.sock" --log-file "$p/logs/client.log" "$@"
SH
chmod 700 "$fixture/peer-run.sh"
peer() { ns="$1"; shift; ip netns exec "$ns" unshare --mount --propagation private "$fixture/peer-run.sh" "$fixture/$ns" "$client" "$fixture/ca.crt" "$@"; }
peer_cli() { ns="$1"; shift; timeout 70 ip netns exec "$ns" unshare --mount --propagation private "$fixture/peer-run.sh" "$fixture/$ns" "$client" "$fixture/ca.crt" "$@"; }
# Independent TCP/UDP canaries on each peer loopback and manager-facing
# private underlay. They stay running across every daemon restart.
cat > "$fixture/canary.py" <<'PY'
import socket,select,sys
ip=sys.argv[1];path=sys.argv[2];ss=[]
for mode in (socket.SOCK_STREAM,socket.SOCK_DGRAM):
    s=socket.socket(socket.AF_INET,mode);s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);s.bind((ip,18880))
    if mode==socket.SOCK_STREAM:s.listen(10)
    ss.append(s)
with open(path,'a',buffering=1) as out:
    while True:
        for s in select.select(ss,[],[],1)[0]:
            if s.type==socket.SOCK_STREAM:
                c,_=s.accept();c.close()
            else:s.recvfrom(65535)
            print('packet',file=out)
PY
ip netns exec "$mgmt" python3 "$fixture/canary.py" 192.0.2.1 "$fixture/m1.events" &
ip netns exec "$mgmt" python3 "$fixture/canary.py" 192.0.2.5 "$fixture/m2.events" &
ip netns exec "$p1" python3 "$fixture/canary.py" 127.0.0.2 "$fixture/$p1/loop.events" &
ip netns exec "$p2" python3 "$fixture/canary.py" 127.0.0.2 "$fixture/$p2/loop.events" &
sleep 1
# Show canaries are real and reachable from unrestricted namespace process.
for pair in "$p1:192.0.2.1" "$p2:192.0.2.5"; do
  ns="${pair%%:*}"; gw="${pair#*:}"
  ip netns exec "$ns" python3 - "$gw" <<'PY'
import socket,sys
for ip in ('127.0.0.2',sys.argv[1]):
    with socket.create_connection((ip,18880),timeout=2):pass
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:s.sendto(b'baseline',(ip,18880))
PY
done
sleep 1
for f in "$fixture/m1.events" "$fixture/m2.events" "$fixture/$p1/loop.events" "$fixture/$p2/loop.events"; do [ "$(wc -l < "$f")" -ge 2 ]; : > "$f"; done
cat > "$fixture/guard.py" <<'PY'
import socket,ssl,sys
fixed='8.8.4.4'
ca,gw,marker=sys.argv[1:]
ctx=ssl.create_default_context(cafile=ca)
with socket.create_connection((fixed,443),timeout=3) as raw:
    with ctx.wrap_socket(raw,server_hostname='mesh.example.net'):pass
for ip in ('127.0.0.2',gw):
    try:s=socket.create_connection((ip,18880),timeout=1)
    except OSError:pass
    else:s.close();raise SystemExit('forbidden TCP reached canary')
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
        try:s.sendto(b'forbidden',(ip,18880))
        except OSError:pass
with open(marker,'a') as f:f.write('GUARD_PASS\n')
PY
# The installed default stock unit has no systemd bind list. The test
# simulates that contract without allowing stock peers to see the runner's
# NetBird paths: each stock ExecStart creates its own private mount namespace.
# The fixed drop-in replaces this ExecStart and installs only its own binds.
official_writable=$(systemctl show netbird.service --all --no-pager -p BindPaths)
official_readonly=$(systemctl show netbird.service --all --no-pager -p BindReadOnlyPaths)
[ "$official_writable" = BindPaths= ] || exit 1
[ "$official_readonly" = BindReadOnlyPaths= ] || exit 1
echo ACTUAL_STOCK_PACKAGE_BIND_LISTS_EMPTY_PASS
cat > "$fixture/stock-run.sh" <<'STOCK'
#!/bin/bash
set -euo pipefail
p="$1"
[ "$(readlink /proc/self/ns/mnt)" != "$(readlink /proc/1/ns/mnt)" ]
for src in "$p/etc" "$p/state" "$p/logs"; do
  [ -d "$src" ] && [ ! -L "$src" ] && [ "$(stat -c '%u:%a' "$src")" = 0:700 ] || exit 1
done
for dest in /etc/netbird /var/lib/netbird /var/log/netbird; do
  [ -d "$dest" ] && [ ! -L "$dest" ] || exit 1
done
mount --bind "$p/etc" /etc/netbird
mount --bind "$p/state" /var/lib/netbird
mount --bind "$p/logs" /var/log/netbird
same_mount() {
  local left right
  left=$(stat -Lc '%d:%i' "$1") && right=$(stat -Lc '%d:%i' "$2") && [ "$left" = "$right" ]
}
same_mount "$p/etc" /etc/netbird
same_mount "$p/state" /var/lib/netbird
same_mount "$p/logs" /var/log/netbird
exec /usr/bin/netbird --daemon-addr "unix://$p/run/netbird.sock" --log-file "$p/logs/client.log" service run --config "$p/etc/config.json"
STOCK
chmod 700 "$fixture/stock-run.sh"
verify_peer_mounts() {
  local ns="$1" kind="$2" base wanted pid left right src dest pair
  case "$kind" in
    stock)
      base="$fixture/$ns"; wanted=/usr/bin/netbird
      left=$(systemctl show "$ns.service" --all --no-pager -p BindPaths) || return 1
      right=$(systemctl show "$ns.service" --all --no-pager -p BindReadOnlyPaths) || return 1
      [ "$left" = BindPaths= ] && [ "$right" = BindReadOnlyPaths= ] || return 1
      ;;
    fixed) base="$fixture/$ns/owned/fixed"; wanted="$base/netbird" ;;
    *) return 1 ;;
  esac
  pid=$(systemctl show "$ns.service" -p MainPID --value) || return 1
  case "$pid" in ''|0|*[!0-9]*) return 1 ;; esac
  [ "$(readlink "/proc/$pid/exe")" = "$wanted" ] || return 1
  for pair in 'etc:/etc/netbird' 'state:/var/lib/netbird' 'logs:/var/log/netbird'; do
    src="$base/${pair%%:*}"; dest="${pair#*:}"
    left=$(stat -Lc '%d:%i' "$src") || return 1
    right=$(stat -Lc '%d:%i' "/proc/$pid/root$dest") || return 1
    [ "$left" = "$right" ] || return 1
  done
  [ "$(systemctl show "$ns.service" -p MainPID --value)" = "$pid" ] || return 1
  printf 'ACTUAL_PEER_PRIVATE_MOUNT_EQUALITY_PASS %s %s\n' "$ns" "$kind"
}
# The runner's actual package service is stopped. Neither synthetic stock
# peers nor the fixed peers may modify its profile or log directories.
cat > "$fixture/global-netbird-hash.py" <<'GLOBAL'
import hashlib,stat
from pathlib import Path
for name in ('/etc/netbird','/var/lib/netbird','/var/log/netbird'):
    base=Path(name);h=hashlib.sha256()
    for path in sorted(base.rglob('*')):
        st=path.lstat()
        rel=str(path.relative_to(base)).encode()
        h.update(len(rel).to_bytes(4,'big')+rel+st.st_mode.to_bytes(4,'big'))
        if stat.S_ISREG(st.st_mode):
            with path.open('rb') as f:
                for block in iter(lambda:f.read(65536),b''):
                    h.update(block)
        elif stat.S_ISLNK(st.st_mode):
            h.update(str(path.readlink()).encode())
    print(h.hexdigest())
GLOBAL
python3 "$fixture/global-netbird-hash.py" > "$fixture/global-netbird-before"
check_global_netbird() {
  python3 "$fixture/global-netbird-hash.py" > "$fixture/global-netbird-after" || return 1
  cmp "$fixture/global-netbird-before" "$fixture/global-netbird-after" || return 1
  echo ACTUAL_GLOBAL_NETBIRD_STATE_UNCHANGED_PASS
}
daemon_start() {
  ns="$1"; dir="$fixture/$ns"
  install -d -m700 "$dir/owned"
  printf 'remnawave-netbird-v1\n' > "$dir/owned/install-v1"; chmod 600 "$dir/owned/install-v1"
  unit="/run/systemd/system/$ns.service"
  cat > "$unit" <<EOF
[Unit]
Description=Disposable isolated stock NetBird peer
[Service]
Type=simple
NetworkNamespacePath=/run/netns/$ns
ExecStart=/usr/bin/unshare --mount --propagation private -- $fixture/stock-run.sh $dir
EOF
  systemctl daemon-reload || return 1
  systemctl start "$ns.service" || return 1
  for _ in $(seq 1 30);do [ -S "$dir/run/netbird.sock" ] && break; sleep 1;done
  runtime "$ns" preflight || return 1
  verify_peer_mounts "$ns" stock || return 1
  runtime "$ns" activate || { systemctl show "$ns.service" -p Result -p ActiveState; journalctl -u "$ns.service" --no-pager -n 20 | grep -E 'FIXED_RUNTIME|Failed|guard.py|Traceback|Error' || true; return 1; }
  verify_peer_mounts "$ns" fixed || return 1
  check_global_netbird || return 1
}
# Canonical route hash mirrors the stable installer: only wt0-owned non-default
# routes ignored. Each namespace's resolver bytes also hashed.
cat > "$fixture/snapshot.py" <<'PY'
import subprocess,json,hashlib
from pathlib import Path
rows=[]
for fam in ('-4','-6'):
    for r in json.loads(subprocess.check_output(['ip','-j',fam,'route','show','table','main'])):
        if r.get('dev')=='wt0' and r.get('dst')!='default':continue
        rows.append([fam,{k:r[k] for k in ('dst','gateway','dev','prefsrc','metric','table','protocol','type','scope','multipath') if k in r}])
print(hashlib.sha256(json.dumps(sorted(rows,key=lambda v:json.dumps(v,sort_keys=True)),sort_keys=True).encode()).hexdigest(),hashlib.sha256(Path('/etc/resolv.conf').read_bytes()).hexdigest())
PY
for ns in "$p1" "$p2"; do
  ip netns exec "$ns" python3 "$fixture/snapshot.py" > "$fixture/$ns/before"
  daemon_start "$ns" || { echo ACTUAL_PEER_DAEMON_SOCKET_FAILED "$ns"; exit 1; }
  sleep 1
  for f in "$fixture/m1.events" "$fixture/m2.events" "$fixture/$p1/loop.events" "$fixture/$p2/loop.events"; do [ ! -s "$f" ]; done
  echo ACTUAL_CGROUP_DAEMON_SOCKET_AND_EGRESS_GUARD_PASS "$ns"
done
flags=(--management-url "$origin" --disable-client-routes=true --disable-server-routes=true --disable-dns=true --disable-firewall=false --block-inbound=false --force-relay=true --allow-remote-jobs=false --disable-ipv6=true)
join() {
  ns="$1"; shift
  if ! peer_cli "$ns" up "${flags[@]}" "$@" >"$fixture/$ns/up.stdout" 2>&1; then
    echo ACTUAL_PEER_JOIN_COMMAND_FAILED "$ns"; return 1
  fi
}
safe_status() {
  ns="$1"
  timeout 6 ip netns exec "$ns" unshare --mount --propagation private "$fixture/peer-run.sh" "$fixture/$ns" "$client" "$fixture/ca.crt" status --json 2>/dev/null | python3 -c 'import json,sys; s=json.load(sys.stdin); m=s.get("management",{}); q=s.get("signal",{}); print(bool(m.get("connected")),bool(q.get("connected")))'
}
wait_connected() {
  ns="$1"
  for _ in $(seq 1 60); do
    [ "$(safe_status "$ns" 2>/dev/null || true)" = "True True" ] && ip -n "$ns" -4 addr show dev wt0 >/dev/null 2>&1 && return 0
    sleep 2
  done
  return 1
}
diag() {
  for ns in "$p1" "$p2"; do
    echo "PEER_DIAGNOSTICS $ns"
    safe_status "$ns" || true
    python3 - "$fixture/$ns" <<'PY'
import sys
from pathlib import Path
p=Path(sys.argv[1]); files=list(p.glob('logs/*.log'))+[p/'up.stdout',p/'daemon.stdout']
log='\n'.join(f.read_text(errors='replace')[-100000:] for f in files if f.exists()).lower()
for name,terms in {'config':['fixed origin','unapproved','unsupported','foreign stun','metrics unsupported'],'permission':['permission denied','operation not permitted'],'tls':['certificate','x509'],'dns':['no such host','lookup'],'relay':['relay'],'signal':['signal'],'management':['management'],'network':['no route','network is unreachable'],'setup':['setup key','setup-key'],'profile':['profile'],'timeout':['context deadline','timed out']}.items():
    n=sum(log.count(t) for t in terms)
    if n:print('SANITIZED_CATEGORY',name,n)
for category,terms in {'loopback_proxy_permission':['loopback proxy','operation not permitted'],'raw_proxy_permission':['raw socket','operation not permitted'],'wireguard_local_udp_failure':['local wireguard port','permission'],'relay_dial_permission':['relay','operation not permitted'],'bind_proxy_factory':['will produce bind proxy'],'kernel_proxy_factory':['will produce udp proxy'],'kernel_wg_disabled':['wireguard','userspace']}.items():
    print('SANITIZED_EXACT_CLASS',category,sum(all(t in line for t in terms) for line in log.splitlines()))
PY
  done
  ip netns exec "$mgmt" python3 "$fixture/api.py" "$fixture" peers | python3 -c 'import json,sys; p=json.load(sys.stdin); print("MANAGEMENT_PEER_COUNT",len(p))' || true
}
command -v tcpdump >/dev/null
ip netns exec "$p1" tcpdump -i eth0 -U -w "$fixture/p1-control.pcap" "udp port 3478 or tcp port 443" >"$fixture/p1-pcap.log" 2>&1 &
capture_pid=$!
sleep 1
for ns in "$p1" "$p2"; do
  if ! runtime "$ns" join; then diag; exit 1; fi
  rm -f "$fixture/$ns/setup.key"
done
for ns in "$p1" "$p2"; do
  if ! wait_connected "$ns"; then echo ACTUAL_PEER_CONNECT_TIMEOUT "$ns"; diag; exit 1; fi
  ip netns exec "$ns" python3 "$fixture/snapshot.py" > "$fixture/$ns/connected"
  cmp "$fixture/$ns/before" "$fixture/$ns/connected"
  echo ACTUAL_PEER_MANAGEMENT_SIGNAL_ROUTES_PASS "$ns"
done
ip netns exec "$mgmt" python3 "$fixture/api.py" "$fixture" peers > "$fixture/peers-before.json"
python3 - "$fixture/peers-before.json" <<'PY'
import json,sys,ipaddress
p=json.load(open(sys.argv[1]));assert len(p)==2
assert len({r['id'] for r in p})==2
assert all(ipaddress.ip_address(r['ip']) in ipaddress.ip_network('100.64.0.0/10') for r in p)
print('ACTUAL_TWO_UNIQUE_SETUP_KEY_REGISTRATIONS_PASS')
PY
overlay() { ip -n "$1" -j -4 addr show dev wt0 | python3 -c 'import json,sys; print(next(a["local"] for i in json.load(sys.stdin) for a in i["addr_info"] if a["family"]=="inet"))'; }
ip1=$(overlay "$p1");ip2=$(overlay "$p2")
mkdir "$fixture/http-root"
printf "rwx-overlay-ok\n" > "$fixture/http-root/index.html"
ip netns exec "$p2" python3 -m http.server 2222 --bind 0.0.0.0 -d "$fixture/http-root" >"$fixture/http.log" 2>&1 &
# No direct underlay path from peer1 to peer2; manager forwarding disabled.
test "$(ip netns exec "$mgmt" sysctl -n net.ipv4.ip_forward)" = 0
! ip netns exec "$p1" curl --noproxy '*' -fsS --max-time 3 http://192.0.2.6:2222/ >/dev/null 2>&1
overlay_probe() {
  dest="$1"
  for _ in $(seq 1 60); do
    ip netns exec "$p1" curl --noproxy '*' -fsS --max-time 3 "http://$dest:2222/" >/dev/null 2>&1 && return 0
    sleep 2
  done
  return 1
}
if ! overlay_probe "$ip2"; then echo ACTUAL_RELAY_OVERLAY_TCP_TIMEOUT; diag; exit 1; fi
# Actual overlay TCP can only traverse fixed relay; underlay between peers is
# unreachable and QUIC path is refused by compiled custom transport.
kill -INT "$capture_pid" 2>/dev/null || true; wait "$capture_pid" || true
stun_packets=$(tcpdump -nr "$fixture/p1-control.pcap" "udp port 3478" 2>/dev/null | wc -l)
control_packets=$(tcpdump -nr "$fixture/p1-control.pcap" "tcp port 443" 2>/dev/null | wc -l)
[ "$stun_packets" = 0 ] && [ "$control_packets" -gt 0 ]
echo ACTUAL_TWO_PEER_TLS_WEBSOCKET_RELAY_OVERLAY_TCP_PASS
printf "ACTUAL_FORCE_RELAY_NO_STUN_PACKETS_PASS %s\n" "$stun_packets"
# Existing setup key files removed. Reconnect without a setup key and require
# unchanged peer identities, route/DNS baseline and application traffic.
peer_cli "$p1" down >"$fixture/$p1/down.stdout" 2>&1
sleep 3
ip netns exec "$p1" python3 "$fixture/snapshot.py" > "$fixture/$p1/down"
cmp "$fixture/$p1/before" "$fixture/$p1/down"
wait_connected "$p2"
join "$p1" --hostname "$p1" || { diag; exit 1; }
wait_connected "$p1" || { diag; exit 1; }
overlay_probe "$ip2" || { diag; exit 1; }
ip netns exec "$mgmt" python3 "$fixture/api.py" "$fixture" peers > "$fixture/peers-after.json"
python3 - "$fixture/peers-before.json" "$fixture/peers-after.json" <<'PY'
import json,sys
a=json.load(open(sys.argv[1]));b=json.load(open(sys.argv[2]))
assert {(r['id'],r['ip']) for r in a}=={(r['id'],r['ip']) for r in b} and len(b)==2
print('ACTUAL_RECONNECT_NO_REREGISTRATION_PASS')
PY
for ns in "$p1" "$p2"; do ip netns exec "$ns" python3 "$fixture/snapshot.py" > "$fixture/$ns/reconnect"; cmp "$fixture/$ns/before" "$fixture/$ns/reconnect"; done
# Real systemd unit restart repeats actual canary and TLS preflight, keeps
# fixed-mode config/identity intact, and restores application TCP.
systemctl restart "$p1.service"
wait_connected "$p1" || { diag; exit 1; }
overlay_probe "$ip2" || { diag; exit 1; }
[ "$(journalctl -u "$p1.service" --no-pager | grep -Fc FIXED_RUNTIME_ACTUAL_TLS_AND_EGRESS_GUARD_PASS)" -ge 2 ]
for f in "$fixture/m1.events" "$fixture/m2.events" "$fixture/$p1/loop.events" "$fixture/$p2/loop.events"; do [ ! -s "$f" ]; done
ip netns exec "$mgmt" python3 "$fixture/api.py" "$fixture" peers > "$fixture/peers-restarted.json"
python3 - "$fixture/peers-before.json" "$fixture/peers-restarted.json" <<'PY'
import json,sys
a=json.load(open(sys.argv[1]));b=json.load(open(sys.argv[2]))
assert {(r['id'],r['ip']) for r in a}=={(r['id'],r['ip']) for r in b} and len(b)==2
PY
echo ACTUAL_SYSTEMD_CGROUP_RESTART_RELAY_IDENTITY_PASS
# Negative config from same trusted isolated server: foreign STUN endpoint
# must be refused by actual custom client's control config path, no overlay.
peer_cli "$p1" down >/dev/null 2>&1
server_stop
# Use stock documented external STUN override; never actually host or contact it.
sed '/  stunPorts: \[3478\]/a\  stuns:\n    - uri: "stun:169.254.169.254:3478"' "$fixture/manager.yaml" > "$fixture/manager-bad.yaml"
server_start "$fixture/manager-bad.yaml"
manager_health
join "$p1" --hostname "$p1" || true
sleep 8
! ip -n "$p1" -4 addr show dev wt0 >/dev/null 2>&1
ip netns exec "$p1" python3 "$fixture/snapshot.py" > "$fixture/$p1/bad"
cmp "$fixture/$p1/before" "$fixture/$p1/bad"
echo ACTUAL_FOREIGN_ADVERTISED_STUN_FAIL_CLOSED_PASS
peer_cli "$p1" down >/dev/null 2>&1 || true
server_stop
server_start "$fixture/manager.yaml"
manager_health
join "$p1" --hostname "$p1" || { diag; exit 1; }
wait_connected "$p1" || { diag; exit 1; }
wait_connected "$p2" || { diag; exit 1; }
overlay_probe "$ip2" || { diag; exit 1; }
# Bad TLS certificate on the exact approved IP. Verify custom daemon cannot
# establish overlay, not just that an unrelated certificate was rejected.
peer_cli "$p1" down >/dev/null 2>&1
server_stop
sed "s|$fixture/server.crt|$fixture/wrong.crt|;s|$fixture/server.key|$fixture/wrong.key|" "$fixture/manager.yaml" > "$fixture/manager-wrong-tls.yaml"
server_start "$fixture/manager-wrong-tls.yaml"
for _ in $(seq 1 30); do ip netns exec "$mgmt" bash -c "echo > /dev/tcp/$fixed/443" >/dev/null 2>&1 && break; sleep 1; done
ip netns exec "$mgmt" bash -c "echo > /dev/tcp/$fixed/443" >/dev/null 2>&1
join "$p1" --hostname "$p1" || true
sleep 5
! ip -n "$p1" -4 addr show dev wt0 >/dev/null 2>&1
ip netns exec "$p1" python3 "$fixture/snapshot.py" > "$fixture/$p1/wrongtls"
cmp "$fixture/$p1/before" "$fixture/$p1/wrongtls"
echo ACTUAL_WRONG_TLS_IDENTITY_FAIL_CLOSED_PASS
for f in "$fixture/m1.events" "$fixture/m2.events" "$fixture/$p1/loop.events" "$fixture/$p2/loop.events"; do [ ! -s "$f" ]; done
for ns in "$p1" "$p2";do
  runtime "$ns" rollback
  test ! -e "$fixture/$ns/owned/fixed"
  verify_peer_mounts "$ns" stock
  check_global_netbird
  ip netns exec "$ns" python3 "$fixture/snapshot.py" > "$fixture/$ns/rollback"
  cmp "$fixture/$ns/before" "$fixture/$ns/rollback"
  ! ip -n "$ns" -4 addr show dev wt0 >/dev/null 2>&1
done
echo ACTUAL_FIXED_RUNTIME_ROLLBACK_PASS
echo ACTUAL_CUSTOM_CLIENT_CGROUP_FULL_LIFECYCLE_PASS
