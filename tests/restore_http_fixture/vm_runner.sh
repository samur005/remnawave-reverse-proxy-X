#!/bin/bash
set -Eeuo pipefail
# Only a GitHub-hosted runner in candidate branch; no SSH to user's machines.
test "${GITHUB_ACTIONS:-}" = true
test "${RUNNER_ENVIRONMENT:-}" = github-hosted
test "${GITHUB_REPOSITORY:-}" = samur005/remnawave-reverse-proxy-X
test "${GITHUB_REF:-}" = refs/heads/qualification/restore-rc7
mode="${1:-}"
[[ "$mode" = precommit || "$mode" = postcommit ]]
git merge-base --is-ancestor dc064387406e7432a35b91175b5a5d4849a0dcde HEAD
git diff --name-only dc064387406e7432a35b91175b5a5d4849a0dcde HEAD | grep -vE '^tests/restore_http_fixture/|^\.github/workflows/qualification-restore-rc7(-vm)?\.yml$' && exit 1 || true
grep -Fx 'LIVE_RELEASE_VERIFIED=False' src/modules/ops_restore_entry.py
grep -Fx 'MIGRATION_RELEASE_VERIFIED=False' src/modules/ops_restore_cache_migration_plan.py
sudo apt-get update -qq
sudo apt-get install -y -qq qemu-system-x86 qemu-utils cloud-image-utils genisoimage
tmp="$(mktemp -d)"
chmod 700 "$tmp"
pid=
cleanup(){ if [[ -n "$pid" ]]; then sudo kill -KILL "$pid" 2>/dev/null || true; fi; rm -rf -- "$tmp"; }
trap cleanup EXIT
# Same cloud image digest previously used in isolated V54/V59 boot tests.
base="$tmp/debian-13-genericcloud-amd64.qcow2"
curl -fsSL --retry 3 --max-time 300 https://cloud.debian.org/images/cloud/trixie/latest/debian-13-genericcloud-amd64.qcow2 -o "$base"
echo '95353a3ba8480eb3560ccbb6cff82738d9d0fb066cc30fff9ce8d6978468f8cb82d5b935b8f150d3f481f33dba62be6b2236e7a79111e33569762269867a2e42  '"$base" | sha512sum -c -
qemu-img create -f qcow2 -F qcow2 -b "$base" "$tmp/guest.qcow2" 28G
mkdir "$tmp/media"
git archive HEAD | gzip -1 >"$tmp/media/source.tar.gz"
( cd "$tmp/media"; sha256sum source.tar.gz > SHA256SUMS )
genisoimage -quiet -R -V RWXRC7FIXTURE -o "$tmp/media.iso" "$tmp/media"
cat > "$tmp/first-meta" <<EOF
instance-id: rwx-restore-rc7-${mode}-bootstrap
local-hostname: rwx-ci-restore-vm
EOF
cat > "$tmp/first-user" <<EOF
#cloud-config
disable_root: true
ssh_pwauth: false
package_update: true
package_upgrade: false
packages: [docker.io, docker-compose, nftables, git, curl, openssl]
runcmd:
  - [bash, -c, 'systemctl stop serial-getty@ttyS0.service || true; exec > >(tee -a /dev/ttyS0) 2>&1; set -e; hostnamectl set-hostname rwx-ci-restore-vm; touch /root/.rwx-ci-virgin-vm; chmod 600 /root/.rwx-ci-virgin-vm; systemctl enable --now docker; mkdir -p /mnt/rwxrc7 /root/rwx-ci-src; mount -o ro -t iso9660 LABEL=RWXRC7FIXTURE /mnt/rwxrc7; cd /mnt/rwxrc7; sha256sum -c SHA256SUMS; tar -xzf source.tar.gz -C /root/rwx-ci-src --no-same-owner; cd /root/rwx-ci-src; export GITHUB_ACTIONS=true RUNNER_ENVIRONMENT=github-hosted GITHUB_REPOSITORY=samur005/remnawave-reverse-proxy-X GITHUB_REF=refs/heads/qualification/restore-rc7 RWX_CRASH_MODE=$mode RWX_VM_CASE=$mode; set +e; timeout 1800 bash tests/restore_http_fixture/run.sh; rc=\$?; echo RWX_VM_BOOTSTRAP_EXIT_\$rc; sync; systemctl poweroff']
EOF
# This guest is downloaded/pinned and then torn down. No credentials or SSH
# forwarding, no production mounts, no access to local user account.
cloud-localds "$tmp/first.iso" "$tmp/first-user" "$tmp/first-meta"
cat > "$tmp/resume-meta" <<EOF
instance-id: rwx-restore-rc7-${mode}-reboot
local-hostname: rwx-ci-restore-vm
EOF
cat > "$tmp/resume-user" <<'EOF'
#cloud-config
disable_root: true
ssh_pwauth: false
network:
  config: disabled
package_update: false
package_upgrade: false
runcmd:
  - [bash, -c, 'systemctl stop serial-getty@ttyS0.service || true; exec > >(tee -a /dev/ttyS0) 2>&1; test -f /root/.rwx-ci-virgin-vm || exit 1; cd /root/rwx-ci-src; set +e; timeout 900 python3 -B tests/restore_http_fixture/vm_recover.py; rc=$?; echo RWX_VM_RECOVERY_EXIT_$rc; sync; systemctl poweroff']
EOF
cloud-localds "$tmp/resume.iso" "$tmp/resume-user" "$tmp/resume-meta"
qemu=(qemu-system-x86_64 -machine q35 -smp 4 -m 6144 -display none -monitor none -no-reboot)
if [[ -e /dev/kvm ]]; then qemu+=(-accel kvm -cpu host); else qemu+=(-accel tcg -cpu max); fi
start_qemu(){
  local phase=$1 seed=$2; shift 2
  # QEMU daemon pid is explicit; only this private VM will receive SIGKILL.
  sudo "${qemu[@]}" -daemonize -pidfile "$tmp/${phase}.pid" -serial "file:$tmp/${phase}.log" \
    -drive "file=$tmp/guest.qcow2,format=qcow2,if=virtio" \
    -drive "file=$tmp/$seed,format=raw,media=cdrom,readonly=on" \
    -drive "file=$tmp/media.iso,format=raw,media=cdrom,readonly=on" "$@"
  pid="$(sudo cat "$tmp/${phase}.pid")"
  [[ "$pid" =~ ^[0-9]+$ ]]
}
await_marker(){
  local phase=$1 pattern=$2 timeout=$3
  local until=$((SECONDS+timeout))
  while ((SECONDS < until)); do
    if sudo grep -aq "^$pattern" "$tmp/${phase}.log"; then return 0; fi
    if ! sudo kill -0 "$pid" 2>/dev/null; then break; fi
    sleep 2
  done
  # Only fixed qualification markers, no cloud-init command or synthetic secret logs.
  sudo grep -aE '^(HTTP_|ACTUAL_|RWX_VM_|FIXTURE_|EXACT_)' "$tmp/${phase}.log" | tail -40 || true
  return 1
}
start_qemu first first.iso -nic user,model=virtio-net-pci
await_marker first "RWX_VM_HARD_POWER_NOW_$mode" 2400
sudo grep -aE '^(HTTP_|ACTUAL_|RWX_VM_|FIXTURE_|EXACT_)' "$tmp/first.log" || true
sudo kill -KILL "$pid";pid=
sleep 4
echo "HOST_ACTUAL_QEMU_PROCESS_KILLED_HARD_POWERLOSS_$mode"
start_qemu reboot resume.iso -nic none
await_marker reboot "RWX_VM_REAL_HARD_REBOOT_PASS_$mode" 1200
# Recovery must return, guest must print successful rc, no second mutation.
await_marker reboot 'RWX_VM_RECOVERY_EXIT_0' 30
sudo grep -aE '^(HTTP_|ACTUAL_|RWX_VM_|FIXTURE_|EXACT_)' "$tmp/reboot.log" || true
echo "RC7_DISPOSABLE_HARD_POWER_CYCLE_RESTORE_COMPLETE_$mode"
