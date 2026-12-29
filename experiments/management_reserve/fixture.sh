#!/usr/bin/env bash
set -euo pipefail
[ "${GITHUB_ACTIONS:-}" = true ] && [ "${RUNNER_ENVIRONMENT:-}" = github-hosted ] && [ "$(id -u)" = 0 ]
cd "$(dirname "$0")"
src="$PWD"
root=$(mktemp -d /tmp/rwx-management-lab.XXXXXX)
chmod 700 "$root"
state=/var/lib/remnawave-management-lab
auth=/etc/ssh/rwx-management-lab
[ ! -e "$state" ] && [ ! -e "$auth" ]
for ns in rwx-panel-lab rwx-node1-lab rwx-node2-lab; do
  ! ip netns list | grep -Fq "$ns"
done
for i in 1 2; do ! id "rwxlab$i" >/dev/null 2>&1; done
cleanup() {
  status=$?
  for ns in rwx-panel-lab rwx-node1-lab rwx-node2-lab; do
    pids=$(ip netns pids "$ns" || true)
    [ -z "$pids" ] || kill $pids 2>/dev/null || true
    ip netns del "$ns" 2>/dev/null || true
  done
  for i in 1 2; do userdel "rwxlab$i" 2>/dev/null || true; done
  rm -rf -- "$root" "$state" "$auth"
  exit "$status"
}
trap cleanup EXIT
install -d -m 700 "$state"
install -d -m 755 "$auth" /run/sshd
for ns in rwx-panel-lab rwx-node1-lab rwx-node2-lab; do
  ip netns add "$ns"; ip -n "$ns" link set lo up
done
for i in 1 2; do
  ip link add "rwx-p$i" type veth peer name "rwx-n$i"
  ip link set "rwx-p$i" netns rwx-panel-lab
  ip link set "rwx-n$i" netns "rwx-node$i-lab"
  ip -n rwx-panel-lab address add "10.219.$i.1/30" dev "rwx-p$i"
  ip -n "rwx-node$i-lab" address add "10.219.$i.2/30" dev "rwx-n$i"
  ip -n rwx-panel-lab link set "rwx-p$i" up
  ip -n "rwx-node$i-lab" link set "rwx-n$i" up
done
for ns in rwx-panel-lab rwx-node1-lab rwx-node2-lab; do
  test -z "$(ip -n "$ns" route show default)"
done
ip -n rwx-panel-lab -j address | jq -e 'length==3' >/dev/null
echo LAB_NO_EXTERNAL_ROUTE
umask 077
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=lab-ca -keyout "$root/ca.key" -out "$root/ca.crt" >/dev/null 2>&1
for name in node1 node2 client; do
  openssl req -newkey rsa:2048 -nodes -subj "/CN=$name" -keyout "$root/$name.key" -out "$root/$name.csr" >/dev/null 2>&1
  openssl x509 -req -in "$root/$name.csr" -CA "$root/ca.crt" -CAkey "$root/ca.key" -CAcreateserial -days 1 -out "$root/$name.crt" >/dev/null 2>&1
done
ssh-keygen -q -t ed25519 -N '' -f "$root/hostkey"
for i in 1 2; do
  useradd -M -s /usr/sbin/nologin -p "$(openssl passwd -6 "$(openssl rand -hex 16)")" "rwxlab$i"
  ssh-keygen -q -t ed25519 -N '' -f "$root/ssh$i"
  printf 'restrict,port-forwarding,permitlisten="127.0.0.1:4100%s" %s\n' "$i" "$(cat "$root/ssh$i.pub")" > "$auth/rwxlab$i"
  chmod 644 "$auth/rwxlab$i"
  printf '[10.219.%s.1]:22022 %s\n' "$i" "$(cut -d ' ' -f 1-2 "$root/hostkey.pub")" >> "$root/known_hosts"
  uuid="00000000-0000-4000-8000-00000000000$i"
  pin=$(openssl x509 -in "$root/node$i.crt" -pubkey -noout | openssl pkey -pubin -outform DER | sha256sum | cut -d ' ' -f1)
  jq -n --arg u "$uuid" --arg a "node$i.fixture-domain.com" --arg p "$pin" --arg s "$(openssl rand -hex 32)" --argjson b "3500$i" --argjson r "4100$i" \
    '{nodeUuid:$u,address:$a,pin:$p,password:$s,brokerPort:$b,reversePort:$r}' > "$root/node$i.json"
  install -m 600 "$root/node$i.json" "$state/$uuid.json"
done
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
AllowUsers rwxlab1 rwxlab2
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
Match User rwxlab1
 PermitListen 127.0.0.1:41001
Match User rwxlab2
 PermitListen 127.0.0.1:41002
EOF
/usr/sbin/sshd -t -f "$root/sshd_config"
ip netns exec rwx-panel-lab /usr/sbin/sshd -f "$root/sshd_config"
for i in 1 2; do
  ip netns exec "rwx-node$i-lab" python3 "$src/fixture.py" serve "$root" "$i" > "$root/node$i.log" 2>&1 &
  ip netns exec rwx-panel-lab python3 "$src/broker.py" "00000000-0000-4000-8000-00000000000$i" > "$root/broker$i.log" 2>&1 &
done
sleep 1
ssh_lab(){
  local n="$1"; shift
  local prefix=()
  if [ "${SSH_LAB_TIMEOUT:-}" = 1 ]; then prefix=(timeout 8); fi
  "${prefix[@]}" ip netns exec "rwx-node$n-lab" ssh -F /dev/null -p 22022 -i "$root/ssh$n" \
    -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$root/known_hosts" \
    -o GlobalKnownHostsFile=/dev/null -o BatchMode=yes -o ExitOnForwardFailure=yes -o ConnectTimeout=3 \
    -o ServerAliveInterval=2 -o ServerAliveCountMax=2 "$@" "rwxlab$n@10.219.$n.1"
}
expect_ssh_refused(){
  local code=0
  SSH_LAB_TIMEOUT=1 ssh_lab "$@" || code=$?
  test "$code" = 255
}
# Before either normal listener exists, remote port for another node is denied.
expect_ssh_refused 1 -N -o RequestTTY=no -R 127.0.0.1:41002:127.0.0.1:2222
expect_ssh_refused 1 -N -o RequestTTY=no -R 0.0.0.0:41001:127.0.0.1:2222
expect_ssh_refused 1 -o RequestTTY=no
for i in 1 2; do
  ip netns exec "rwx-node$i-lab" python3 "$src/fixture.py" direct "$root" "$i"
  ssh_lab "$i" -N -o RequestTTY=no -R "127.0.0.1:4100$i:127.0.0.1:2222" > "$root/ssh$i.log" 2>&1 &
done
# Await listener convergence and inspect exact loopback addresses; no public binding.
for i in $(seq 1 15); do
  if ip netns exec rwx-panel-lab ss -H -ltn | grep -Fq '127.0.0.1:41002' && ip netns exec rwx-panel-lab ss -H -ltn | grep -Fq '127.0.0.1:41001'; then break; fi
  sleep 1
done
ip netns exec rwx-panel-lab ss -H -ltn | grep -E ':(3500[12]|4100[12]) ' > "$root/listeners"
test "$(wc -l < "$root/listeners")" = 4
test "$(grep -c '127.0.0.1:' "$root/listeners")" = 4
ip netns exec rwx-panel-lab python3 "$src/fixture.py" initial "$root"
# SSH host pin fails independently (wrong key from fixture, not enrollment).
cp "$root/known_hosts" "$root/known_hosts.good"
ssh-keygen -q -t ed25519 -N '' -f "$root/wrong-host"
printf '[10.219.1.1]:22022 %s\n' "$(cut -d ' ' -f 1-2 "$root/wrong-host.pub")" > "$root/known_hosts"
expect_ssh_refused 1 -N -o RequestTTY=no -R 127.0.0.1:41001:127.0.0.1:2222
mv "$root/known_hosts.good" "$root/known_hosts"
echo SSH_WRONG_HOST_KEY_AND_UNAUTHORIZED_LISTEN_REFUSED
# Drop only node1 SSH, without modifying node1 direct TLS service.
for pid in $(ip netns pids rwx-node1-lab); do
  if [ "$(cat /proc/$pid/comm)" = ssh ]; then kill "$pid"; fi
done
for i in $(seq 1 15); do
  if ! ip netns exec rwx-panel-lab ss -H -ltn | grep -Fq '127.0.0.1:41001'; then break; fi
  sleep 1
done
ip netns exec rwx-panel-lab python3 "$src/fixture.py" drop "$root"
ip netns exec rwx-node1-lab python3 "$src/fixture.py" direct "$root" 1
ip netns exec rwx-node2-lab python3 "$src/fixture.py" direct "$root" 2
# Reconnect explicitly, no route marker or DB writes.
ssh_lab 1 -N -o RequestTTY=no -R 127.0.0.1:41001:127.0.0.1:2222 > "$root/ssh1-recovered.log" 2>&1 &
for i in $(seq 1 15); do
  if ip netns exec rwx-panel-lab ss -H -ltn | grep -Fq '127.0.0.1:41001'; then break; fi
  sleep 1
done
ip netns exec rwx-panel-lab python3 "$src/fixture.py" initial "$root"
for ns in rwx-panel-lab rwx-node1-lab rwx-node2-lab; do test -z "$(ip -n "$ns" route show default)"; done
echo REVERSE_MANAGEMENT_PREREQUISITE_ONLY_PASS
