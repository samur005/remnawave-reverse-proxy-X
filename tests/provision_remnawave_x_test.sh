#!/bin/bash
# Dry-run checks for Remnawave X turnkey helpers. No API calls, no VPS changes.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=/dev/null
source "$ROOT/src/modules/provision_remnawave_x.sh"

fail() { echo "FAIL: $*" >&2; exit 1; }
pass() { echo "ok: $*"; }

# Official edition must skip turnkey work.
REMN_EDITION=official
rwx_is_remnawave_x_edition && fail "official edition should not be treated as Remnawave X"
pass "official edition is skipped"

REMN_EDITION=custom
rwx_is_remnawave_x_edition || fail "custom edition should be Remnawave X"
pass "custom edition is Remnawave X"

rwx_is_private_address "172.30.0.1" || fail "172.30.0.1 must be private"
rwx_is_private_address "172.30.0.1:2222" || fail "172.30.0.1:2222 must be private"
rwx_is_private_address "10.0.0.2" || fail "10.0.0.2 must be private"
rwx_is_private_address "192.168.1.1" || fail "192.168.1.1 must be private"
rwx_is_private_address "127.0.0.1" || fail "127.0.0.1 must be private"
rwx_is_private_address "localhost" || fail "localhost must be private"
rwx_is_private_address "::1" || fail "::1 must be private"

if rwx_is_private_address "node.144.31.53.140.sslip.io"; then
    fail "hostname must stay public"
fi
if rwx_is_private_address "10.example.com"; then
    fail "10.example.com is a hostname, not a private IP"
fi
if rwx_is_private_address "8.8.8.8"; then
    fail "8.8.8.8 must be public"
fi
if rwx_is_private_address "144.31.53.140"; then
    fail "public IPv4 must be public"
fi
pass "private/public address checks"

# Start at 8443, skip reserved and already used ports.
picked="$(rwx_pick_port 8443 "22 80 443 56000 56001 56003 8443 10002")"
[ "$picked" = "8444" ] || fail "expected 8444 when 8443 is taken, got $picked"
picked2="$(rwx_pick_port 10002 "22 80 443 56000 10002")"
[ "$picked2" = "10003" ] || fail "expected 10003 when 10002 is taken, got $picked2"
pass "port picker skips reserved and taken ports ($picked, $picked2)"

# The default AmneziaWG (AWG) port must stay reserved for the node sidecar.
printf '%s\n' $RWX_RESERVED_PORTS | grep -qx 51820 || fail "51820 (AWG) must be reserved"
picked_awg="$(rwx_pick_port 51820 "$(rwx_sshd_ports)")"
[ "$picked_awg" != "51820" ] || fail "port picker must skip the AWG port 51820"
pass "AWG port 51820 is reserved ($picked_awg)"

# Recover the selfsteal domain from a combined panel+node layout.
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cat > "$tmp/docker-compose.yml" <<'EOF'
      environment:
          - SELF_STEAL_DOMAIN=node.example.com
          - PANEL_DOMAIN=panel.example.com
EOF
got="$(rwx_local_public_host "$tmp")"
[ "$got" = "node.example.com" ] || fail "expected node.example.com from compose, got $got"
pass "local public host from Caddy compose"

tmp2=$(mktemp -d)
cat > "$tmp2/.env" <<'EOF'
PANEL_DOMAIN=panel.example.com
SUB_PUBLIC_DOMAIN=sub.example.com
EOF
cat > "$tmp2/nginx.conf" <<'EOF'
server {
    server_name panel.example.com;
    listen unix:/dev/shm/nginx.sock ssl proxy_protocol;
}
server {
    server_name sub.example.com;
    listen unix:/dev/shm/nginx.sock ssl proxy_protocol;
}
server {
    server_name node.example.com;
    listen unix:/dev/shm/nginx.sock ssl proxy_protocol;
    root /var/www/html;
}
server {
    listen unix:/dev/shm/nginx.sock ssl proxy_protocol default_server;
    server_name _;
}
EOF
got="$(rwx_local_public_host "$tmp2")"
[ "$got" = "node.example.com" ] || fail "expected node.example.com from nginx.conf, got $got"
rm -rf "$tmp2"
pass "local public host from nginx selfsteal server_name"

# Menu entry: no local panel, or Official edition, must show a clear skip
# and must not crash. LANG is the locale string in this dry-run; give
# rwx_msg an associative array so set -u does not trip on LANG[$key].
declare -A LANG=()
COLOR_YELLOW=""
COLOR_RESET=""
COLOR_GREEN=""
panel_is_installed() { return 1; }
out="$(manage_remnawave_x_turnkey)"
echo "$out" | grep -q "needs the panel on this server" || fail "no-panel path should show RWX_PROVISION_NO_PANEL, got: $out"
pass "menu turnkey reports missing panel"

panel_is_installed() { return 0; }
REMN_EDITION=official
out="$(manage_remnawave_x_turnkey)"
echo "$out" | grep -q "skipped (Official edition or no node)" || fail "official edition should show RWX_PROVISION_SKIP, got: $out"
pass "menu turnkey skips Official edition"

# jq calls that build JSON only from --arg/--argjson must use -n: with
# stdin closed or redirected they used to print nothing (empty bodies).
got=$(rwx_build_missing_inbounds '{"inbounds":[{"protocol":"vless","port":443},{"protocol":"hysteria","port":8447}]}' localhost "22 443" </dev/null)
echo "$got" | jq -e 'map(.protocol) == ["trojan","shadowsocks"]' >/dev/null || fail "missing inbounds must build with stdin closed, got: $got"
pass "missing inbounds build without stdin"

# --- RU whitelist DIRECT routing + routing backup / rollback ----------------
# Fake panel: one profile kept in a file, PATCH rewrites it. No network.
fake=$(mktemp -d)
RWX_ROUTING_BACKUP_DIR="$fake/backup/routing"
PROFILE_UUID="11111111-2222-3333-4444-555555555555"
cat > "$fake/config.json" <<'EOF'
{"log":{"loglevel":"warning"},
 "inbounds":[{"tag":"VLESS_RU","port":443,"protocol":"vless"},{"tag":"BRIDGE_IN","port":12081,"protocol":"vless"}],
 "outbounds":[{"tag":"DIRECT","protocol":"freedom"},{"tag":"BLOCK","protocol":"blackhole"},{"tag":"TUN_OUTBOUND_TO_DE","protocol":"vless"}],
 "routing":{"domainStrategy":"IPIfNonMatch","rules":[
   {"ip":["geoip:private"],"outboundTag":"BLOCK"},
   {"domain":["geosite:private"],"outboundTag":"BLOCK"},
   {"protocol":["bittorrent"],"outboundTag":"BLOCK"},
   {"vlessRoute":"3","outboundTag":"TUN_OUTBOUND_TO_DE"},
   {"domain":["geosite:google"],"outboundTag":"TUN_OUTBOUND_TO_DE"}
 ]}}
EOF
: > "$fake/patches"
make_api_request() {
    local method="$1" url="$2" body="${4:-}" path
    path="/${url#http://*/}"
    case "$method $path" in
        "GET /api/config-profiles")
            jq -c --arg u "$PROFILE_UUID" '{response:{configProfiles:[{uuid:$u, name:"Russia", config:.}]}}' "$fake/config.json"
            ;;
        "GET /api/config-profiles/"*)
            jq -c --arg u "$PROFILE_UUID" '{response:{uuid:$u, name:"Russia", config:.}}' "$fake/config.json"
            ;;
        "PATCH /api/config-profiles")
            echo "$body" | jq -e --arg u "$PROFILE_UUID" '.uuid==$u' >/dev/null || { echo '{}'; return 0; }
            echo "$body" | jq -c '.config' > "$fake/config.json"
            echo "$body" | jq -c '{response:{uuid, config}}'
            echo "PATCH" >> "$fake/patches"
            ;;
        *) echo '{}' ;;
    esac
}
RWX_API_HOST="127.0.0.1:3000"
RWX_API_TOKEN="test"
orig_config=$(jq -c . "$fake/config.json")
wl_count() { jq '[.routing.rules[] | select(.outboundTag=="DIRECT" and ((.domain // []) | index("geosite:category-gov-ru")))] | length' "$fake/config.json"; }

out="$(rwx_apply_ru_whitelist "$PROFILE_UUID")" || fail "apply whitelist failed: $out"
[ "$(wl_count)" = "1" ] || fail "expected one whitelist rule after apply"
idx=$(jq '[.routing.rules | to_entries[] | select(.value.outboundTag=="DIRECT") | .key] | first' "$fake/config.json")
[ "$idx" = "3" ] || fail "whitelist rule must follow the three BLOCK rules (index 3), got $idx"
jq -e '.routing.rules[4].vlessRoute=="3"' "$fake/config.json" >/dev/null || fail "vlessRoute rule must come right after the whitelist rule"
jq -e '.routing.rules[3] | (.domain|index("geosite:rutube")) and (.domain|index("domain:rustore.ru")) and (.domain|length)==29 and (keys==["domain","outboundTag"])' "$fake/config.json" >/dev/null \
    || fail "whitelist rule must hold all 29 entries and only standard Xray keys"
pass "whitelist goes after BLOCK and before vlessRoute"

jq -e --argjson o "$orig_config" '.inbounds==$o.inbounds and .outbounds==$o.outbounds and .log==$o.log and .routing.domainStrategy==$o.routing.domainStrategy
    and (.routing.rules | map(select(.outboundTag!="DIRECT"))) == $o.routing.rules' "$fake/config.json" >/dev/null \
    || fail "apply must preserve inbounds, outbounds and other rules"
pass "inbounds, outbounds and other rules preserved"

nb=$(ls -1 "$RWX_ROUTING_BACKUP_DIR"/*.json | wc -l)
[ "$nb" = "1" ] || fail "expected one backup after apply, got $nb"
b1=$(ls -1 "$RWX_ROUTING_BACKUP_DIR"/*.json)
jq -e --argjson o "$orig_config" --arg u "$PROFILE_UUID" '.uuid==$u and .name=="Russia" and (.timestamp|length)>0 and .routing==$o.routing' "$b1" >/dev/null \
    || fail "backup must hold uuid, name, timestamp and the previous routing"
pass "backup saved before the change"

after_apply=$(jq -c . "$fake/config.json")
out="$(rwx_apply_ru_whitelist "$PROFILE_UUID")" || fail "second apply failed: $out"
[ "$(wl_count)" = "1" ] || fail "second apply duplicated the whitelist rule"
[ "$(jq -c . "$fake/config.json")" = "$after_apply" ] || fail "second apply changed the config"
[ "$(ls -1 "$RWX_ROUTING_BACKUP_DIR"/*.json | wc -l)" = "1" ] || fail "no-op apply must not write a backup"
pass "apply is idempotent"

# A stale whitelist rule (older list) is updated in place.
jq -c '.routing.rules[3].domain = ["geosite:category-gov-ru","domain:old.ru"]' "$fake/config.json" > "$fake/t" && mv "$fake/t" "$fake/config.json"
out="$(rwx_apply_ru_whitelist "$PROFILE_UUID")" || fail "update apply failed: $out"
[ "$(jq -c . "$fake/config.json")" = "$after_apply" ] || fail "stale whitelist rule must be updated in place"
pass "stale whitelist rule updated in place"

# A profile without DIRECT gets a freedom DIRECT outbound.
cfg_nodirect=$(echo "$orig_config" | jq -c '.outbounds |= map(select(.tag!="DIRECT")) | del(.routing)')
got=$(rwx_routing_apply_whitelist "$cfg_nodirect")
echo "$got" | jq -e '(.outbounds | map(select(.tag=="DIRECT" and .protocol=="freedom")) | length)==1 and (.routing.rules|length)==1' >/dev/null \
    || fail "missing DIRECT outbound must be added"
pass "DIRECT outbound added when missing"

# Remove only the whitelist rule.
out="$(rwx_remove_ru_whitelist "$PROFILE_UUID")" || fail "remove failed: $out"
[ "$(wl_count)" = "0" ] || fail "remove left the whitelist rule"
[ "$(jq -c . "$fake/config.json")" = "$orig_config" ] || fail "remove must leave the original config"
pass "whitelist rule removed cleanly"

# Rollback: restore the very first backup (before any whitelist).
rwx_apply_ru_whitelist "$PROFILE_UUID" >/dev/null || fail "re-apply failed"
jq -c '.inbounds += [{"tag":"NEW_IN","port":8443,"protocol":"trojan"}]' "$fake/config.json" > "$fake/t" && mv "$fake/t" "$fake/config.json"
list=$(rwx_routing_backups_list)
first_line=$(sed -n 1p <<<"$list")
last_line=$(sed -n '$p' <<<"$list")
[ "$(echo "$last_line" | cut -f1)" = "$b1" ] || fail "backups must be listed newest first"
echo "$first_line" | cut -f3 | grep -qx "Russia" || fail "backup list must show the profile name"
before=$(ls -1 "$RWX_ROUTING_BACKUP_DIR"/*.json | wc -l)
out="$(rwx_routing_rollback "$b1")" || fail "rollback failed: $out"
jq -e --argjson o "$orig_config" '.routing==$o.routing' "$fake/config.json" >/dev/null || fail "rollback must restore the exact routing"
jq -e '.inbounds | any(.tag=="NEW_IN")' "$fake/config.json" >/dev/null || fail "rollback must keep current inbounds"
[ "$(ls -1 "$RWX_ROUTING_BACKUP_DIR"/*.json | wc -l)" = "$((before + 1))" ] || fail "rollback must save a pre-rollback snapshot"
newest=$(rwx_routing_backups_list)
newest=$(sed -n 1p <<<"$newest")
echo "$newest" | cut -f4 | grep -qx "pre-rollback" || fail "newest backup must be the pre-rollback snapshot"
jq -e '.routing.rules | any(.outboundTag=="DIRECT")' "$(echo "$newest" | cut -f1)" >/dev/null || fail "pre-rollback snapshot must hold the routing being replaced"
pass "rollback restores exact routing and snapshots the current one"

# Turnkey step defaults to No and never touches the profile.
patches_before=$(wc -l < "$fake/patches")
RWX_RU_WHITELIST=no rwx_offer_ru_whitelist >/dev/null || fail "offer must not fail"
reading() { printf -v "$2" '%s' ""; }
rwx_offer_ru_whitelist >/dev/null || fail "offer must not fail"
[ "$(wc -l < "$fake/patches")" = "$patches_before" ] || fail "turnkey whitelist step must default to No"
RWX_RU_WHITELIST=yes rwx_offer_ru_whitelist >/dev/null || fail "offer yes must not fail"
[ "$(wl_count)" = "1" ] || fail "RWX_RU_WHITELIST=yes must apply to the single profile"
unset -f reading
pass "turnkey whitelist step is opt-in"
rm -rf "$fake"

# Run the actual automatic and manual entrypoints against an in-memory panel.
(
    REMN_EDITION=custom
    FIXTURE_PROFILE_UUID=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee
    FIXTURE_NODE_UUID=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeef
    FIXTURE_INBOUND_UUID=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeed
    fixture='{"inbounds":[{"tag":"Steal","protocol":"vless","port":443,"streamSettings":{"network":"tcp","security":"reality"}}]}'
    dir=$(mktemp -d)
    trap 'rm -rf "$dir"' EXIT
    rwx_api() {
        case "$1 $2" in
            "GET /api/nodes")
                jq -nc --arg n "$FIXTURE_NODE_UUID" --arg p "$FIXTURE_PROFILE_UUID" --arg i "$FIXTURE_INBOUND_UUID"                     '{response:{nodes:[{uuid:$n,name:"Test",configProfile:{activeConfigProfileUuid:$p,activeInbounds:[$i]}}]}}'
                ;;
            "GET /api/config-profiles")
                jq -nc --arg p "$FIXTURE_PROFILE_UUID" --arg i "$FIXTURE_INBOUND_UUID" --argjson c "$fixture"                     '{response:{configProfiles:[{uuid:$p,config:$c,inbounds:[{uuid:$i,tag:"Steal",type:"vless",port:443}]}]}}'
                ;;
            "PATCH /api/config-profiles")
                printf '%s\n' "$3" > "$dir/profile-write"
                jq -c '{response:.}' <<<"$3"
                ;;
            *) fail "unexpected API call: $1 $2" ;;
        esac
    }
    rwx_ensure_squad() { jq -e --arg i "$FIXTURE_INBOUND_UUID" '.==[$i]' <<<"$1" >/dev/null; }
    rwx_ensure_hosts() { jq -e 'map([.protocol,.port]) == [["vless",443]]' <<<"$5" >/dev/null; }
    rwx_ensure_qwdtt() { printf '%s\n' "$2" > "$dir/qwdtt"; }
    rwx_offer_ru_whitelist() { return 0; }
    rwx_sshd_ports() { echo 22; }
    rwx_ufw_allow_port() { return 0; }
    command() { if [ "$*" = "-v ufw" ]; then return 1; fi; builtin command "$@"; }

    run_remnawave_x_turnkey panel.invalid fake-token node.invalid "$FIXTURE_NODE_UUID" >/dev/null
    [ ! -e "$dir/profile-write" ] || fail "automatic provisioning must not add optional Xray inbounds"
    [ "$(cat "$dir/qwdtt")" = "$FIXTURE_NODE_UUID" ] || fail "automatic provisioning must still configure the qWDTT sidecar"

    provision_remnawave_x_turnkey panel.invalid fake-token node.invalid "$FIXTURE_NODE_UUID" >/dev/null ||
        fail "explicit managed provisioning failed"
    jq -e '.config.inbounds | map(.protocol) == ["vless","trojan","shadowsocks","hysteria"]'         "$dir/profile-write" >/dev/null || fail "explicit managed provisioning must still offer all optional Xray inbounds"
)
pass "automatic provisioning preserves VLESS Reality only; manual provisioning and qWDTT remain available"

echo "All provision helper tests passed."
