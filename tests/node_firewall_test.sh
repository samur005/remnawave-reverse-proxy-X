#!/bin/bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=../src/modules/node_firewall.sh
source "$ROOT/src/modules/node_firewall.sh"

pass=0
assert_eq() {
    local expected="$1" actual="$2" msg="$3"
    if [ "$expected" != "$actual" ]; then
        echo "FAIL: $msg" >&2
        echo "  expected: $expected" >&2
        echo "  actual:   $actual" >&2
        exit 1
    fi
    pass=$((pass + 1))
}

# 1. Input validation
nf_valid_ipv4 "85.92.155.72" || { echo "FAIL: valid IP rejected"; exit 1; }
! nf_valid_ipv4 "999.1.1.1" || { echo "FAIL: invalid IP accepted"; exit 1; }
! nf_valid_ipv4 "85.92.155.72; id" || { echo "FAIL: injection IP accepted"; exit 1; }
nf_valid_port "2222" || { echo "FAIL: valid port rejected"; exit 1; }
! nf_valid_port "0" || { echo "FAIL: port 0 accepted"; exit 1; }
pass=$((pass + 5))

# 2. Realistic PL node iptables-save with stale panel IP DROP and no -i lo rule
SAMPLE_IPTABLES='*filter
:INPUT ACCEPT [0:0]
:FORWARD ACCEPT [0:0]
:OUTPUT ACCEPT [0:0]
-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT
-A INPUT -s 94.232.42.146/32 -p tcp -m tcp --dport 2222 -m comment --comment "rn-api" -j ACCEPT
-A INPUT -s 155.212.191.60/32 -p tcp -m tcp --dport 2222 -m comment --comment "rn-api-panel" -j ACCEPT
-A INPUT ! -s 153.51.118.195/32 -p tcp -m tcp --dport 2222 -m comment --comment "rn-api" -j DROP
-A INPUT -p tcp -m tcp --dport 443 -j ACCEPT
COMMIT'

OUT1=$(printf '%s\n' "$SAMPLE_IPTABLES" | nf_transform_iptables_save "85.92.155.72" 2222)

# Verify loopback rule is present and BEFORE DROP
lo_line=$(printf '%s\n' "$OUT1" | grep -n -- '-i lo -p tcp -m tcp --dport 2222 -m comment --comment "rn-api-lo" -j ACCEPT' | cut -d: -f1)
panel_line=$(printf '%s\n' "$OUT1" | grep -n -- '-s 85.92.155.72/32 -p tcp -m tcp --dport 2222 -m comment --comment "rn-api-panel" -j ACCEPT' | cut -d: -f1)
drop_line=$(printf '%s\n' "$OUT1" | grep -n -- '! -s 85.92.155.72/32 -p tcp -m tcp --dport 2222 -m comment --comment "rn-api" -j DROP' | cut -d: -f1)

[ -n "$lo_line" ] || { echo "FAIL: missing lo rule"; exit 1; }
[ -n "$panel_line" ] || { echo "FAIL: missing panel rule"; exit 1; }
[ -n "$drop_line" ] || { echo "FAIL: missing updated drop rule"; exit 1; }
(( lo_line < drop_line )) || { echo "FAIL: lo rule not before drop"; exit 1; }
(( panel_line < drop_line )) || { echo "FAIL: panel rule not before drop"; exit 1; }
pass=$((pass + 5))

# Verify stale IPs were removed
for old in 94.232.42.146 155.212.191.60 153.51.118.195; do
    if printf '%s\n' "$OUT1" | grep -q "$old"; then
        echo "FAIL: stale IP $old still present" >&2
        exit 1
    fi
    pass=$((pass + 1))
done

# Verify non-2222 rules preserved
printf '%s\n' "$OUT1" | grep -q -- '--dport 22 -j ACCEPT' || { echo "FAIL: SSH rule lost"; exit 1; }
printf '%s\n' "$OUT1" | grep -q -- '--dport 443 -j ACCEPT' || { echo "FAIL: 443 rule lost"; exit 1; }
pass=$((pass + 2))

# 3. Idempotency: running a second time produces byte-identical output
OUT2=$(printf '%s\n' "$OUT1" | nf_transform_iptables_save "85.92.155.72" 2222)
assert_eq "$OUT1" "$OUT2" "iptables reconciliation must be idempotent"

# 4. Non-rn-api generic DROP on 2222: loopback and panel ACCEPT still inserted BEFORE it
GENERIC_DROP='*filter
:INPUT ACCEPT [0:0]
-A INPUT -p tcp --dport 2222 -j DROP
COMMIT'
OUT3=$(printf '%s\n' "$GENERIC_DROP" | nf_transform_iptables_save "85.92.155.72" 2222)
lo3=$(printf '%s\n' "$OUT3" | grep -n -- '-i lo' | cut -d: -f1)
drop3=$(printf '%s\n' "$OUT3" | grep -n -- '-j DROP' | cut -d: -f1)
(( lo3 < drop3 )) || { echo "FAIL: lo rule not before generic DROP"; exit 1; }
pass=$((pass + 1))

# 5. UFW dry-run with mock ufw command
TMPBIN=$(mktemp -d)
trap 'rm -rf "$TMPBIN"' EXIT
cat > "$TMPBIN/ufw" <<'EOF'
#!/bin/bash
if [ "$1" = "status" ] && [ "$2" = "numbered" ]; then
    cat <<'UFW'
Status: active

     To                         Action      From
     --                         ------      ----
[ 1] 22/tcp                     ALLOW IN    Anywhere
[ 2] 2222/tcp                   ALLOW IN    94.232.42.146
[ 3] 2222/tcp                   ALLOW IN    155.212.191.60             # old-panel
[ 4] 2222/tcp                   ALLOW IN    85.92.155.72               # rn-api-panel
[ 5] 2222/tcp on lo             ALLOW IN    Anywhere                   # rn-api-lo
[ 6] 443/tcp                    ALLOW IN    Anywhere
UFW
fi
EOF
chmod +x "$TMPBIN/ufw"
UFW_PLAN=$(PATH="$TMPBIN:$PATH" nf_reconcile_ufw "85.92.155.72" 2222 1)
printf '%s\n' "$UFW_PLAN" | grep -q 'ufw allow in on lo to any port 2222 proto tcp comment rn-api-lo' || { echo "FAIL: ufw lo missing"; exit 1; }
printf '%s\n' "$UFW_PLAN" | grep -q 'ufw allow from 85.92.155.72 to any port 2222 proto tcp comment rn-api-panel' || { echo "FAIL: ufw panel missing"; exit 1; }
# Should delete rules 3 then 2 (reverse order), and NOT delete 1, 4, 5, 6
DELETES=$(printf '%s\n' "$UFW_PLAN" | grep '^ufw --force delete' | tr '\n' ' ' | sed 's/ $//')
assert_eq "ufw --force delete 3 ufw --force delete 2" "$DELETES" "ufw stale deletes in reverse order"

echo "OK: node_firewall_test.sh ($pass assertions passed)"
