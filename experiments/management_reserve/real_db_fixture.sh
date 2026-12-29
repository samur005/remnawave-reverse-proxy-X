#!/usr/bin/env bash
set -euo pipefail
[ "${GITHUB_ACTIONS:-}" = true ] && [ "${RUNNER_ENVIRONMENT:-}" = github-hosted ] && [ "$(id -u)" = 0 ]
cd "$(dirname "$0")"
src="$PWD"
backend="$(realpath "$1")"
root=$(mktemp -d /tmp/rwx-management-real.XXXXXX)
chmod 700 "$root"
state=/var/lib/remnawave-management-rfc1918-lab
private=/run/remnawave-management
installroot=/opt/remnawave-management-rfc1918-lab
auth=/etc/ssh/rwx-management-real
unit=/etc/systemd/system/rwx-management-lab@.service
dropin=/etc/systemd/system/rwx-management-lab@.service.d
for p in "$state" "$private" "$installroot" "$auth" "$unit" "$dropin" /etc/netns/rwx-backend-real; do test ! -e "$p"; done
for ns in rwx-panel-real rwx-backend-real rwx-node1-real rwx-node2-real; do ! ip netns list | grep -Fq "$ns"; done
for i in 1 2; do ! id "rwxreal$i" >/dev/null 2>&1; ! docker inspect "rwx-node-real$i" >/dev/null 2>&1; done
for c in rwx-pg-real rwx-cache-real rwx-data-client-real; do ! docker inspect "$c" >/dev/null 2>&1; done
uuid(){ printf '00000000-0000-4000-8000-00000000000%s' "$1"; }
cleanup() {
  status=$?
  if [ "$status" != 0 ]; then
    for i in 1 2; do
      echo "=== node$i status ==="; docker logs --tail 30 "rwx-node-real$i" 2>&1 || true
      systemctl status --no-pager "rwx-management-lab@$(uuid "$i")" 2>&1 | tail -20 || true
      tail -20 "$root/ssh$i.log" || true
      docker exec "rwx-node-real$i" cat /tmp/rwx-data.log 2>&1 || true
      ip netns exec "rwx-node$i-real" ss -ltn 2>&1 || true
      ip netns exec "rwx-node$i-real" nft list ruleset 2>&1 | tail -80 || true
    done
    docker logs --tail 50 rwx-data-client-real 2>&1 || true
    ip netns exec rwx-backend-real ss -ltn 2>&1 || true
    ip netns exec rwx-panel-real nft list ruleset 2>&1 || true
  fi
  for i in 1 2; do
    systemctl stop "rwx-management-lab@$(uuid "$i")" 2>/dev/null || true
    docker rm -f "rwx-node-real$i" >/dev/null 2>&1 || true
  done
  for c in rwx-data-client-real rwx-cache-real rwx-pg-real; do docker rm -f "$c" >/dev/null 2>&1 || true; done
  for ns in rwx-panel-real rwx-backend-real rwx-node1-real rwx-node2-real; do
    pids=$(ip netns pids "$ns" 2>/dev/null || true)
    [ -z "$pids" ] || kill $pids 2>/dev/null || true
    ip netns del "$ns" 2>/dev/null || true
  done
  for i in 1 2; do userdel "rwxreal$i" 2>/dev/null || true; done
  rm -rf -- "$root" "$state" "$private" "$installroot" "$auth" "$unit" "$dropin" /etc/netns/rwx-backend-real
  systemctl daemon-reload || true
  exit "$status"
}
trap cleanup EXIT
install -d -m 700 "$state" "$private" "$private/brokers" "$private/candidate-attestations" "$installroot"
install -d -m 755 "$auth" /run/sshd "$dropin" /etc/netns/rwx-backend-real
install -m 600 "$src/broker_rfc1918.py" "$installroot/broker.py"
install -m 644 "$src/rwx-management-lab@.service" "$unit"
printf '[Service]\nNetworkNamespacePath=/run/netns/rwx-panel-real\n' > "$dropin/namespace.conf"
systemctl daemon-reload
umask 077
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=lab-ca -keyout "$root/ca.key" -out "$root/ca.crt" >/dev/null 2>&1
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$root/jwt.key" >/dev/null 2>&1
openssl pkey -in "$root/jwt.key" -pubout -out "$root/jwt.pub" >/dev/null
for name in node1 node2 client; do
  openssl req -newkey rsa:2048 -nodes -subj "/CN=$name" -keyout "$root/$name.key" -out "$root/$name.csr" >/dev/null 2>&1
  openssl x509 -req -in "$root/$name.csr" -CA "$root/ca.crt" -CAkey "$root/ca.key" -CAcreateserial -days 1 -out "$root/$name.crt" >/dev/null 2>&1
done
# Verify actual Node-X archive before attaching isolated namespaces.
image='ghcr.io/samur005/node-x:3.4.6-x.9-v62-rc1'
curl -fLsS --retry 3 https://github.com/samur005/node-X/releases/download/3.4.6-x.9-v62-rc1/image-3.4.6-x.9-v62-rc1-linux-amd64.tar.gz -o "$root/node.tar.gz"
printf '%s  %s\n' 341fbcdb66e164fa23920a18f6c451ddefc10b41e702e9c01dabfb2a942e186a "$root/node.tar.gz" | sha256sum -c -
gzip -t "$root/node.tar.gz"; docker load -i "$root/node.tar.gz"
found=$(docker image inspect "$image" --format '{{.Id}}')
test "$found" = sha256:19ac15a3e184af7f9d136f7e7c42a4494d2181d5affec83a2491cde06dde9d1b || test "$found" = sha256:a8bab8e5d5977da26c0c79b85092a1db2520e9d75a15aa4c86b9f763911adb98
# All images are obtained before isolated namespaces are connected.
docker pull postgres:18.6
docker pull valkey/valkey:9.1.2-alpine
docker image inspect postgres:18.6 valkey/valkey:9.1.2-alpine --format '{{.Id}} {{json .RepoDigests}}'
dbpass=$(openssl rand -hex 24)
printf 'POSTGRES_USER=fixture_admin\nPOSTGRES_PASSWORD=%s\nPOSTGRES_DB=postgres\n' "$dbpass" > "$root/postgres.env"
docker run -d --network none --name rwx-pg-real --env-file "$root/postgres.env" postgres:18.6 >/dev/null
pgpid=$(docker inspect -f '{{.State.Pid}}' rwx-pg-real)
test "$pgpid" -gt 1
test "$(readlink /proc/$pgpid/ns/net)" != "$(readlink /proc/self/ns/net)"
ip netns attach rwx-backend-real "$pgpid"
ip -n rwx-backend-real link set lo up
docker run -d --network container:rwx-pg-real --name rwx-cache-real valkey/valkey:9.1.2-alpine valkey-server --port 6379 --save "" --appendonly no >/dev/null
ip netns add rwx-panel-real; ip -n rwx-panel-real link set lo up
export DATABASE_URL="postgresql://fixture_admin:$dbpass@127.0.0.1:5432/postgres?schema=public"
export DIRECT_URL="$DATABASE_URL"
for i in $(seq 1 45); do
  if docker exec rwx-pg-real pg_isready -U fixture_admin -d postgres >/dev/null 2>&1 && docker exec rwx-cache-real valkey-cli ping | grep -Fxq PONG; then break; fi
  sleep 1
done
docker exec rwx-pg-real pg_isready -U fixture_admin -d postgres
docker exec rwx-cache-real valkey-cli ping | grep -Fx PONG

for i in 1 2; do
  jq -n --rawfile caCertPem "$root/ca.crt" --rawfile jwtPublicKey "$root/jwt.pub" --rawfile nodeCertPem "$root/node$i.crt" --rawfile nodeKeyPem "$root/node$i.key" \
    '{caCertPem:$caCertPem,jwtPublicKey:$jwtPublicKey,nodeCertPem:$nodeCertPem,nodeKeyPem:$nodeKeyPem}' | base64 -w0 > "$root/node$i.secret"
  printf 'NODE_PORT=2222\nSECRET_KEY=%s\nSNI_VERIFICATION=false\n' "$(cat "$root/node$i.secret")" > "$root/node$i.env"
  docker run -d --privileged --network none --name "rwx-node-real$i" --env-file "$root/node$i.env" "$image" >/dev/null
  pid=$(docker inspect -f '{{.State.Pid}}' "rwx-node-real$i")
  [ "$pid" -gt 1 ]
  test "$(readlink /proc/$pid/ns/net)" != "$(readlink /proc/self/ns/net)"
  ip netns attach "rwx-node$i-real" "$pid"
  ip -n "rwx-node$i-real" link set lo up
done
for i in 1 2 3; do
  target="rwx-node$i-real"; [ "$i" != 3 ] || target=rwx-backend-real
  ip link add "rwx-p$i" type veth peer name "rwx-n$i"
  ip link set "rwx-p$i" netns rwx-panel-real
  ip link set "rwx-n$i" netns "$target"
  ip -n rwx-panel-real address add "10.219.$i.1/30" dev "rwx-p$i"
  ip -n "$target" address add "10.219.$i.2/30" dev "rwx-n$i"
  ip -n rwx-panel-real link set "rwx-p$i" up
  ip -n "$target" link set "rwx-n$i" up
done
for i in 1 2; do
  ip -n "rwx-node$i-real" route add 10.219.3.0/30 via "10.219.$i.1"
  ip -n rwx-backend-real route add "10.219.$i.0/30" via 10.219.3.1
done
ip netns exec rwx-panel-real sysctl -qw net.ipv4.ip_forward=1
for ns in rwx-panel-real rwx-backend-real rwx-node1-real rwx-node2-real; do
  test -z "$(ip -n "$ns" route show default)"
done
ip netns exec rwx-panel-real nft -f - <<'NFT'
table inet rwx_real {
 chain input {
  type filter hook input priority filter; policy accept;
  iifname "rwx-p3" ip saddr 10.219.3.2 ip daddr 10.219.3.1 tcp dport {35001,35002} accept
  tcp dport {35001,35002} reject with tcp reset
 }
 chain forward {
  type filter hook forward priority filter; policy drop;
  ct state established,related accept
  iifname "rwx-p3" ip saddr 10.219.3.2 ip daddr {10.219.1.2,10.219.2.2} tcp dport {2222,14443} accept
 }
}
NFT
cat > /etc/netns/rwx-backend-real/hosts <<'HOSTS'
127.0.0.1 localhost
10.219.1.2 node1.fixture-domain.com
10.219.2.2 node2.fixture-domain.com
HOSTS
ssh-keygen -q -t ed25519 -N '' -f "$root/hostkey"
host_hash=$(sha256sum "$root/hostkey.pub" | cut -d ' ' -f1)
for i in 1 2; do
  useradd -M -s /usr/sbin/nologin -p "$(openssl passwd -6 "$(openssl rand -hex 16)")" "rwxreal$i"
  ssh-keygen -q -t ed25519 -N '' -f "$root/ssh$i"
  ssh_hash=$(sha256sum "$root/ssh$i.pub" | cut -d ' ' -f1)
  printf 'restrict,port-forwarding,permitlisten="127.0.0.1:3100%s" %s\n' "$i" "$(cat "$root/ssh$i.pub")" > "$auth/rwxreal$i"
  chmod 644 "$auth/rwxreal$i"
  printf '[10.219.%s.1]:22022 %s\n' "$i" "$(cut -d ' ' -f 1-2 "$root/hostkey.pub")" >> "$root/known_hosts"
  u=$(uuid "$i")
  pin=$(openssl x509 -in "$root/node$i.crt" -pubkey -noout | openssl pkey -pubin -outform DER | sha256sum | cut -d ' ' -f1)
  jq -n --arg u "$u" --arg a "node$i.fixture-domain.com" --arg p "$pin" --arg s "$(openssl rand -hex 32)" \
    --arg h "$host_hash" --arg k "$ssh_hash" --argjson b "3500$i" --argjson r "3100$i" \
    '{nodeUuid:$u,address:$a,pin:$p,password:$s,brokerPort:$b,reversePort:$r,brokerHost:"10.219.3.1",peerSource:"10.219.3.2",hostKeyHash:$h,sshKeyHash:$k}' > "$root/node$i.json"
  jq 'del(.hostKeyHash,.sshKeyHash)' "$root/node$i.json" > "$state/$u.json"
  jq '{nodeUuid,pin,password,host:.brokerHost,port:.brokerPort}' "$root/node$i.json" > "$private/brokers/$u.json"
done
# Verify strict root ownership/link checks on actual files before services start.
python3 - "$src" "$state" <<'PY'
import sys, pathlib, os
sys.path.insert(0,sys.argv[1]);from broker_rfc1918 import load_scope,Refused
root=pathlib.Path(sys.argv[2]);u='00000000-0000-4000-8000-000000000001'
p=root/(u+'.json');q=root/'extra';data=p.read_bytes()
def reject():
 try:load_scope(u,root)
 except (Refused,OSError):return
 raise AssertionError("unsafe record accepted")
assert load_scope(u,root).node_uuid==u
os.chmod(p,0o644);reject();os.chmod(p,0o600)
os.link(p,q);reject();q.unlink()
p.rename(q);p.symlink_to(q);reject();p.unlink();q.rename(p)
p.write_bytes(data[:10]);reject();p.write_bytes(data)
assert load_scope(u,root).node_uuid==u
print("ROOT_RECORD_MODE_LINK_AND_PARSE_GUARDS_OK")
PY
cat > "$root/sshd_config" <<EOF
Port 22022
ListenAddress 10.219.1.1
ListenAddress 10.219.2.1
HostKey $root/hostkey
PidFile $root/sshd.pid
AuthorizedKeysFile $auth/%u
StrictModes yes
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
UsePAM no
AllowUsers rwxreal1 rwxreal2
X11Forwarding no
AllowAgentForwarding no
AllowStreamLocalForwarding no
AllowTcpForwarding remote
PermitOpen none
GatewayPorts no
PermitTTY no
MaxSessions 0
ForceCommand /bin/false
LogLevel ERROR
Match User rwxreal1
 PermitListen 127.0.0.1:31001
Match User rwxreal2
 PermitListen 127.0.0.1:31002
EOF
/usr/sbin/sshd -t -f "$root/sshd_config"
ip netns exec rwx-panel-real /usr/sbin/sshd -f "$root/sshd_config"
ssh_lab(){
  local n="$1"; shift
  ip netns exec "rwx-node$n-real" ssh -F /dev/null -p 22022 -i "$root/ssh$n" \
    -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$root/known_hosts" \
    -o GlobalKnownHostsFile=/dev/null -o BatchMode=yes -o ExitOnForwardFailure=yes -o ConnectTimeout=3 \
    -o ServerAliveInterval=2 -o ServerAliveCountMax=2 -N -R "127.0.0.1:3100$n:127.0.0.1:2222" "rwxreal$n@10.219.$n.1"
}
for i in 1 2; do
  systemctl start "rwx-management-lab@$(uuid "$i")"
  ssh_lab "$i" > "$root/ssh$i.log" 2>&1 &
done
for i in $(seq 1 30); do
  if ip netns exec rwx-panel-real ss -H -ltn | grep -Fq '127.0.0.1:31002' && ip netns exec rwx-panel-real ss -H -ltn | grep -Fq '127.0.0.1:31001' && ip netns exec rwx-panel-real ss -H -ltn | grep -Fq '10.219.3.1:35002' && ip netns exec rwx-panel-real ss -H -ltn | grep -Fq '10.219.3.1:35001' && ip netns exec rwx-node1-real ss -H -ltn | grep -Fq ':2222' && ip netns exec rwx-node2-real ss -H -ltn | grep -Fq ':2222'; then break; fi
  sleep 1
done
for i in 1 2; do
  systemctl is-active --quiet "rwx-management-lab@$(uuid "$i")"
  ip netns exec rwx-panel-real ss -H -ltn | grep -Fq "10.219.3.1:3500$i"
  ip netns exec rwx-panel-real ss -H -ltn | grep -Fq "127.0.0.1:3100$i"
  ip netns exec "rwx-node$i-real" ss -H -ltn | grep -Fq ':2222'
done
if ip netns exec rwx-node1-real timeout 3 bash -c 'exec 3<>/dev/tcp/10.219.3.1/35001' 2>/dev/null; then exit 1; fi
echo RFC1918_BROKER_FIREWALL_REJECTS_OTHER_SOURCE
# A public-looking lab-only origin is bound to panel loopback and reachable
# solely through explicit node routes, with no default/external route. This
# preserves Xray freedom finalrule private-address protections.
ip -n rwx-panel-real address add 11.50.0.1/32 dev lo
for i in 1 2; do ip -n "rwx-node$i-real" route add 11.50.0.1/32 via "10.219.$i.1"; done
# Actual representative data-plane VLESS connection, using the same UUID as
# the fixture subscriber. Standalone Xray processes are distinct from the
# fixed management port and we don't claim panel-issued subscription rendering.
for i in 1 2; do
  jq -n '{log:{loglevel:"info"},inbounds:[{listen:"0.0.0.0",tag:"DATA",port:14443,protocol:"vless",settings:{clients:[{id:"aaaaaaaa-1111-4111-8111-000000000001"}],decryption:"none"},streamSettings:{network:"tcp",security:"none"}}],outbounds:[{tag:"direct",protocol:"freedom"}]}' > "$root/xray-node$i.json"
  docker cp "$root/xray-node$i.json" "rwx-node-real$i:/tmp/rwx-fixture-data.json"
  docker exec -d "rwx-node-real$i" sh -c 'exec /usr/local/bin/xray run -config /tmp/rwx-fixture-data.json >/tmp/rwx-data.log 2>&1'
done
cat > "$root/xray-client.json" <<'JSON'
{"log":{"loglevel":"info"},"inbounds":[{"listen":"127.0.0.1","tag":"n1","port":10901,"protocol":"socks","settings":{"auth":"noauth"}},{"listen":"127.0.0.1","tag":"n2","port":10902,"protocol":"socks","settings":{"auth":"noauth"}}],"outbounds":[{"tag":"to1","protocol":"vless","settings":{"vnext":[{"address":"10.219.1.2","port":14443,"users":[{"id":"aaaaaaaa-1111-4111-8111-000000000001","encryption":"none"}]}]},"streamSettings":{"network":"tcp","security":"none"}},{"tag":"to2","protocol":"vless","settings":{"vnext":[{"address":"10.219.2.2","port":14443,"users":[{"id":"aaaaaaaa-1111-4111-8111-000000000001","encryption":"none"}]}]},"streamSettings":{"network":"tcp","security":"none"}}],"routing":{"rules":[{"type":"field","inboundTag":["n1"],"outboundTag":"to1"},{"type":"field","inboundTag":["n2"],"outboundTag":"to2"}]}}
JSON
docker run -d --network container:rwx-pg-real --name rwx-data-client-real --entrypoint /usr/local/bin/xray -v "$root/xray-client.json:/tmp/rwx-data.json:ro" "$image" run -config /tmp/rwx-data.json >/dev/null
cat > "$root/data-origin.py" <<'PY'
import http.server
class Handler(http.server.BaseHTTPRequestHandler):
 def do_GET(self):
  data=self.client_address[0].encode()
  self.send_response(200);self.send_header('Content-Length',str(len(data)));self.end_headers();self.wfile.write(data)
 def log_message(self,*a):pass
http.server.ThreadingHTTPServer(('11.50.0.1',18080),Handler).serve_forever()
PY
ip netns exec rwx-panel-real python3 "$root/data-origin.py" > "$root/origin.log" 2>&1 &
for j in $(seq 1 20); do
  if ip netns exec rwx-panel-real ss -H -ltn | grep -Fq "11.50.0.1:18080"; then break; fi
  sleep 1
done
ip netns exec rwx-panel-real ss -H -ltn | grep -F "11.50.0.1:18080" || { cat "$root/origin.log" >&2; exit 1; }
data_probe(){
  for i in 1 2; do
    local result
    result=$(ip netns exec rwx-backend-real curl --noproxy "" --max-time 10 -fsS --socks5-hostname "127.0.0.1:1090$i" "http://11.50.0.1:18080/")
    if [ "$result" != "10.219.$i.2" ]; then echo "Unexpected fixture source node$i: $result" >&2; return 1; fi
  done
  echo ACTUAL_VLESS_FIXTURE_DATA_BOTH_NODES_UNCHANGED
}
for i in 1 2; do
  for j in $(seq 1 20); do
    if ip netns exec "rwx-node$i-real" ss -H -ltn | grep -Fq ":14443" && ip netns exec rwx-backend-real ss -H -ltn | grep -Fq ":1090$i"; then break; fi
    sleep 1
  done
  ip netns exec "rwx-node$i-real" ss -H -ltn | grep -F ":14443"
  ip netns exec rwx-backend-real ss -H -ltn | grep -F ":1090$i"
  test "$(ip netns exec "rwx-node$i-real" curl --noproxy "*" --max-time 5 -fsS "http://11.50.0.1:18080/")" = "10.219.$i.2"
  ip netns exec rwx-backend-real timeout 4 bash -c "exec 3<>/dev/tcp/10.219.$i.2/14443"
done
data_probe
cd "$backend"
cp "$src/backend_db_fixture.ts" .rwx-db-fixture.ts
migration=prisma/migrations/20261229010000_rwx_management_route_cas_expiry
test -d "$migration"
mv "$migration" "$root/new-expiry-migration"
ip netns exec rwx-backend-real node node_modules/prisma/build/index.js migrate deploy
docker exec rwx-pg-real psql -U fixture_admin -d postgres -Atc 'select count(*) from _prisma_migrations where finished_at is not null and rolled_back_at is null' | grep -Fx 171
docker exec rwx-cache-real valkey-cli -n 15 SET rwx-lab-sentinel unchanged | grep -Fx OK
run_health(){
  ip netns exec rwx-backend-real node --import tsx .rwx-db-fixture.ts "$root" "$1"
  data_probe
  docker exec rwx-cache-real valkey-cli -n 15 GET rwx-lab-sentinel | grep -Fx unchanged
}
run_health initialize
# Simulate real in-place migration of already existing enrolled rows.
mv "$root/new-expiry-migration" "$migration"
ip netns exec rwx-backend-real node node_modules/prisma/build/index.js migrate deploy
docker exec rwx-pg-real psql -U fixture_admin -d postgres -Atc 'select count(*) from _prisma_migrations where finished_at is not null and rolled_back_at is null' | grep -Fx 172
run_health expiry
# Block only one direct management path (not SSH or another node).
ip netns exec rwx-panel-real nft insert rule inet rwx_real forward iifname rwx-p3 ip daddr 10.219.1.2 tcp dport 2222 reject with tcp reset comment direct-test
run_health direct-drop
handle=$(ip netns exec rwx-panel-real nft -a list chain inet rwx_real forward | awk '/direct-test/{print $NF}')
test -n "$handle"
ip netns exec rwx-panel-real nft delete rule inet rwx_real forward handle "$handle"
run_health recovered
# Drop reserve tunnel: exact direct path still healthy; node2 unaffected.
for p in $(ip netns pids rwx-node1-real); do if [ "$(cat /proc/$p/comm)" = ssh ]; then kill "$p"; fi; done
for i in $(seq 1 15); do if ! ip netns exec rwx-panel-real ss -H -ltn | grep -Fq '127.0.0.1:31001'; then break; fi; sleep 1; done
run_health ssh-drop
ssh_lab 1 > "$root/ssh1-recovered.log" 2>&1 &
sleep 2
run_health reconnected
pid=$(systemctl show -p MainPID --value "rwx-management-lab@$(uuid 1)")
pid2=$(systemctl show -p MainPID --value "rwx-management-lab@$(uuid 2)")
systemctl restart "rwx-management-lab@$(uuid 1)"
sleep 1
test "$pid" != "$(systemctl show -p MainPID --value "rwx-management-lab@$(uuid 1)")"
test "$pid2" = "$(systemctl show -p MainPID --value "rwx-management-lab@$(uuid 2)")"
run_health broker-restarted
for ns in rwx-panel-real rwx-backend-real rwx-node1-real rwx-node2-real; do test -z "$(ip -n "$ns" route show default)"; done
echo REAL_DB_VALKEY_INTERNAL_ROUTE_CAS_ONLY_PASS
