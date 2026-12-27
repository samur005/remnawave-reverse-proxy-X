#!/usr/bin/env bash
set -eo pipefail
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
DIR_REMNAWAVE="$tmp/"
source "$(dirname "$0")/../src/modules/server_routing.sh"
entry=10000000-0000-0000-0000-000000000001
exit_node=10000000-0000-0000-0000-000000000002
ep=20000000-0000-0000-0000-000000000001
xp=20000000-0000-0000-0000-000000000002
nodes=$(jq -nc --arg a "$entry" --arg b "$exit_node" --arg c "$ep" --arg d "$xp" '[{uuid:$a,address:"8.8.8.8",isConnected:true,configProfile:{activeConfigProfileUuid:$c},port:2222},{uuid:$b,address:"9.9.9.9",isConnected:true,configProfile:{activeConfigProfileUuid:$d},port:2222}]')
sr_fetch_nodes(){ SR_NODES_JSON="$nodes"; }
sr_ruex_enabled(){ return 1; }
sr_get_profile(){
    SR_PROFILE_CONFIG='{"inbounds":[{"tag":"PUBLIC","port":443}],"outbounds":[{"tag":"DIRECT"},{"tag":"BLOCK"}]}'
}
sr_panel_public_ip(){ echo 1.1.1.1; }
re_target_load_by_host(){ RE_KEY="$tmp/key"; }
touch "$tmp/key"
re_run_host_n(){ return 0; }
sr_wizard_check "$entry" "$exit_node" direct 9999
if sr_wizard_check "$entry" "$entry" direct 9999; then exit 1; fi
if sr_wizard_check "$entry" "$exit_node" invalid 9999; then exit 1; fi
if sr_wizard_check "$entry" "$exit_node" direct 443; then exit 1; fi
nodes=$(jq -c --arg p "$ep" '.[1].configProfile.activeConfigProfileUuid=$p' <<<"$nodes")
if sr_wizard_check "$entry" "$exit_node" direct 9999; then exit 1; fi
nodes=$(jq -c --arg p "$xp" '.[1].configProfile.activeConfigProfileUuid=$p' <<<"$nodes")
mkdir -p "$SR_CONF_DIR"
printf 'profile_uuid=%s\n' "$xp" > "$SR_CONF_DIR/existing.bridge"
if sr_wizard_check "$entry" "$exit_node" direct 9999; then exit 1; fi
rm "$SR_CONF_DIR/existing.bridge"
if sr_wizard_check "$entry" "$exit_node" direct 2222; then exit 1; fi
if sr_wizard_public_ipv4 999.1.1.1 || sr_wizard_public_ipv4 192.168.0.1; then exit 1; fi
re_run_host_n(){ return 1; }
if sr_wizard_check "$entry" "$exit_node" direct 9999; then exit 1; fi
echo 'wizard: 9 checks passed' 
