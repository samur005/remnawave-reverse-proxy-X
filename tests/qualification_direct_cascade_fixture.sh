#!/bin/bash
set -Eeuo pipefail
# Disposable runner only. Never point at a live panel.
test "${GITHUB_ACTIONS:-}" = true && test "${RUNNER_ENVIRONMENT:-}" = github-hosted && test "$(id -u)" = 0
test -d /opt/remnawave && test -d /opt/remnawave-maintenance
test ! -e /usr/local/remnawave_reverse
work=/tmp/rwx-cascade-fixture
test ! -e "$work"; mkdir -m 700 "$work"
umask 077
export RWX_REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
names=(rwx-cascade-entry rwx-cascade-exit)
ips=(11.50.0.11 11.50.0.12)
network=rwx-cascade-fixture
for name in "${names[@]}"; do ! docker inspect "$name" >/dev/null 2>&1; done
! docker network inspect "$network" >/dev/null 2>&1
! ip route show 11.50.0.0/24 | grep -q .
origin=''
cleanup_fixture() {
  [ -z "$origin" ] || kill "$origin" 2>/dev/null || true
  docker network disconnect "$network" remnawave 2>/dev/null || true
  for name in "${names[@]}"; do docker rm -f "$name" >/dev/null 2>&1 || true; done
  docker network rm "$network" >/dev/null 2>&1 || true
}
# Build before isolated network exists; package downloads only on CI.
cat > "$work/Dockerfile" <<'DOCKERFILE'
FROM debian:13-slim
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends docker.io docker-cli openssh-server curl ca-certificates openssl ufw iproute2 iptables procps && rm -rf /var/lib/apt/lists/*
CMD ["sleep","infinity"]
DOCKERFILE
docker build --pull -t rwx-cascade-fixture-base:local "$work"
docker image inspect rwx-cascade-fixture-base:local --format '{{.Id}}'
node_image='ghcr.io/samur005/node-x:3.4.6-x.9-v62-rc1'
found=$(docker image inspect "$node_image" --format '{{.Id}}')
test "$found" = sha256:19ac15a3e184af7f9d136f7e7c42a4494d2181d5affec83a2491cde06dde9d1b || test "$found" = sha256:a8bab8e5d5977da26c0c79b85092a1db2520e9d75a15aa4c86b9f763911adb98
docker save "$node_image" -o "$work/node.tar"
ssh-keygen -q -t ed25519 -N '' -f "$work/panel"
openssl req -new -x509 -nodes -newkey rsa:2048 -subj /CN=11.50.0.1 -addext subjectAltName=IP:11.50.0.1 -days 1 -keyout "$work/origin.key" -out "$work/origin.crt" >/dev/null 2>&1
modprobe tun || test -e /dev/net/tun
test -c /dev/net/tun
# /24 is used exclusively in this disposable runner. Internal Docker network
# forbids outside forwarding; verify no default route within either node.
docker network create --internal --subnet 11.50.0.0/24 --gateway 11.50.0.1 "$network"
docker network connect --ip 11.50.0.2 "$network" remnawave
# Cleanup even if the qualification step exits early.
trap cleanup_fixture EXIT
cat > "$work/origin.py" <<'PY'
import ssl,http.server
class Handler(http.server.BaseHTTPRequestHandler):
 def do_GET(self):
  raw=self.client_address[0].encode()
  self.send_response(200);self.send_header('Content-Length',str(len(raw)));self.end_headers();self.wfile.write(raw)
 def log_message(self,*a):pass
s=http.server.ThreadingHTTPServer(('11.50.0.1',18443), Handler)
ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.load_cert_chain('/tmp/rwx-cascade-fixture/origin.crt','/tmp/rwx-cascade-fixture/origin.key')
s.socket=ctx.wrap_socket(s.socket,server_side=True);s.serve_forever()
PY
python3 "$work/origin.py" & origin=$!
host_netns=$(readlink /proc/self/ns/net)
for i in 0 1; do
 name=${names[$i]};ip=${ips[$i]}
 docker run -d --privileged --network "$network" --ip "$ip" --hostname "$name" --name "$name" rwx-cascade-fixture-base:local >/dev/null
 # Namespace check before any UFW operation.
 test "$(docker exec "$name" readlink /proc/self/ns/net)" != "$host_netns"
 test -z "$(docker exec "$name" ip route show default)"
 test -z "$(docker exec "$name" ip -6 route show default)"
 docker cp "$work/panel.pub" "$name:/tmp/fixture-panel.pub"
 docker cp "$work/origin.crt" "$name:/usr/local/share/ca-certificates/cascade-fixture.crt"
 docker exec "$name" sh -ec '
   set -e
   test -z "$(ip route show default)"
   command -v docker >/dev/null
   update-ca-certificates >/dev/null
   mkdir -p -m 700 /root/.ssh /run/sshd /var/lib/remnawave
   install -m 600 /tmp/fixture-panel.pub /root/.ssh/authorized_keys
   rm -f /etc/ssh/ssh_host_*_key /etc/ssh/ssh_host_*_key.pub
   ssh-keygen -A >/dev/null
   printf "PermitRootLogin prohibit-password\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nPubkeyAuthentication yes\n" > /etc/ssh/sshd_config.d/99-fixture.conf
   /usr/sbin/sshd -t
   /usr/sbin/sshd
   ufw default deny incoming >/dev/null; ufw default allow outgoing >/dev/null
   ufw allow from 11.50.0.1 to any port 22 proto tcp >/dev/null
   ufw allow from 11.50.0.2 to any port 2222 proto tcp >/dev/null
   ufw allow from 11.50.0.1 to any port 14443 proto tcp >/dev/null
   ufw --force enable >/dev/null
   ufw status verbose | grep "^Status: active"
   mkdir -p -m 700 /tmp/decoy
   openssl req -new -x509 -nodes -newkey rsa:2048 -days 1 -subj /CN=fixture.example.com -keyout /tmp/decoy/key.pem -out /tmp/decoy/cert.pem >/dev/null 2>&1
   (openssl s_server -accept 127.0.0.1:4443 -cert /tmp/decoy/cert.pem -key /tmp/decoy/key.pem -tls1_3 -alpn h2,http/1.1 -quiet </dev/null >/tmp/decoy.log 2>&1 &)
 '
 # Disposable fixture's pre-existing entry host admits the peer exit's
 # baseline test source. Do not add this after snapshots or during apply.
 if [ "$i" = 0 ]; then docker exec "$name" ufw allow from 11.50.0.12 to any port 14443 proto tcp >/dev/null; fi
 # Nested daemons do not touch network routes: they use host mode relative to
 # each isolated container, and no bridge or iptables management.
 docker exec -d "$name" sh -ec 'exec dockerd --storage-driver=vfs --iptables=false --ip-forward=false --bridge=none --ip-masq=false >/tmp/fixture-dockerd.log 2>&1'
 ready=false
 for n in {1..60}; do if docker exec "$name" docker info >/dev/null 2>&1; then ready=true; break; fi; sleep 2; done
 if [ "$ready" != true ]; then docker exec "$name" docker info >&2 || true; docker exec "$name" tail -20 /tmp/fixture-dockerd.log >&2 || true; exit 1; fi
 docker exec -i "$name" docker load -i /dev/stdin < "$work/node.tar" >/dev/null
 actual=$(docker exec "$name" docker image inspect --format '{{.Id}}' "$node_image")
 test "$actual" = sha256:a8bab8e5d5977da26c0c79b85092a1db2520e9d75a15aa4c86b9f763911adb98 || test "$actual" = sha256:19ac15a3e184af7f9d136f7e7c42a4494d2181d5affec83a2491cde06dde9d1b
 test "$(docker exec "$name" curl --max-time 10 -4fsS https://11.50.0.1:18443)" = "$ip"
done
python3 "$RWX_REPO/tests/qualification_direct_cascade_fixture.py"
echo V63_DIRECT_REAL_PANEL_TWO_SSH_UFW_NODE_X_QUALIFICATION_OK
