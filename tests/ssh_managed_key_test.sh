#!/bin/bash
set -euo pipefail
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
DIR_REMNAWAVE="$tmp/"
source "$(dirname "$0")/../src/modules/remote_exec.sh"
mkdir -p "$RE_KEY_DIR" "$RE_CONF_DIR"
marker=remnawave-bridge-1234567890abcdef12345678
key="$RE_KEY_DIR/$marker"
touch "$key" "$key.pub"
manual="$RE_KEY_DIR/manual-key"
touch "$manual"
re_target_write 8.8.8.8 22 root "$key" "managed"
printf 'panel_address=managed.example.net\n' >> "$RE_CONF_DIR/8.8.8.8_22.target"
re_target_write 1.1.1.1 22 root "$manual" "manual"
# Mock the only network call; assert exact argument list.
ssh() { printf '%s\n' "$@" > "$tmp/ssh.args"; }
re_try_key 8.8.8.8 22 root "$key"
grep -Fxq 'StrictHostKeyChecking=yes' "$tmp/ssh.args"
grep -Fxq 'GlobalKnownHostsFile=/dev/null' "$tmp/ssh.args"
grep -Fxq 'HostKeyAlgorithms=ssh-ed25519' "$tmp/ssh.args"
! grep -Fxq 'StrictHostKeyChecking=accept-new' "$tmp/ssh.args"
re_try_key 1.1.1.1 22 root "$manual"
grep -Fxq 'StrictHostKeyChecking=accept-new' "$tmp/ssh.args"
re_target_load_by_host managed.example.net
test "$RE_HOST" = 8.8.8.8
re_ssh_run hostname
grep -Fxq 'StrictHostKeyChecking=yes' "$tmp/ssh.args"
re_run_host_n 8.8.8.8 hostname
grep -Fxq 'StrictHostKeyChecking=yes' "$tmp/ssh.args"
if re_candidate_keys | grep -Fxq "$key"; then echo "Dedicated key leaked to unrelated candidates"; exit 1; fi
# Managed revocation removes the exact marker and private key, preserving unrelated target.
declare -A LANG=( [RE_REVOKING]=revoke [RE_REVOKE_OK]=ok [RE_REVOKE_REMOTE_FAIL]='failed %s %s' )
COLOR_YELLOW="" COLOR_RESET=""
step_do() { :; }; step_ok() { :; }
re_ssh_run() { printf '%s\n' "$@" > "$tmp/revoke"; }
re_target_load_by_host 8.8.8.8
re_revoke_target
grep -Fq "$marker\$" "$tmp/revoke"
test ! -e "$key" && test ! -e "$key.pub"
test -e "$manual" && test -e "$RE_CONF_DIR/1.1.1.1_22.target"
test ! -e "$RE_CONF_DIR/8.8.8.8_22.target"
# Earlier, manually verified Baget enrollments use IP-based keys/comments.
previous_key="$RE_KEY_DIR/rwx-bridge-9.9.9.9"
touch "$previous_key" "$previous_key.pub"
re_target_write 9.9.9.9 22 root "$previous_key" "Baget"
re_try_key 9.9.9.9 22 root "$previous_key"
grep -Fxq 'HostKeyAlgorithms=ssh-ed25519' "$tmp/ssh.args"
re_target_load_by_host 9.9.9.9
re_revoke_target
grep -Fq 'rwx-baget-9\.9\.9\.9$' "$tmp/revoke"
test ! -e "$previous_key" && test -e "$manual"
echo "managed SSH key strict pin and revocation tests passed"
