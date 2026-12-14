#!/bin/bash
# Remnawave X only: after the panel is up, finish a turnkey setup
# from managed inbounds to hosts and qWDTT. Idempotent: never delete
# objects or duplicate inbounds/hosts that already exist.
#
# VK session cookies (remixsid) are never invented or submitted here.
# autoVkHash is only enabled as a panel option. The installer does not
# generate VK hashes and does not require cookies during install.
# Cookie values are never logged.

RWX_MANAGED_PROTOS="vless trojan shadowsocks hysteria"
RWX_QWDTT_PORT=56000
# 51820 is the default AmneziaWG (AWG) server port (UDP).
RWX_RESERVED_PORTS="22 80 443 56000 56001 56003 51820"

rwx_msg() {
    local key="$1"
    shift || true
    local fmt="${LANG[$key]:-}"
    if [ -z "$fmt" ]; then
        case "$key" in
            RWX_PROVISION_START) fmt="Remnawave X: finishing turnkey setup (inbounds, squad, hosts, qWDTT)..." ;;
            RWX_PROVISION_OK) fmt="Remnawave X turnkey setup is in place" ;;
            RWX_PROVISION_SKIP) fmt="Remnawave X turnkey setup skipped (Official edition or no node)" ;;
            RWX_PROVISION_FAIL) fmt="Remnawave X turnkey setup could not finish: %s (the panel itself is up)" ;;
            RWX_PROVISION_PRIVATE) fmt="Public node address %s is private — hosts were not created with that address" ;;
            RWX_PROVISION_NO_PANEL) fmt="Remnawave X turnkey setup needs the panel on this server" ;;
            RWX_INBOUNDS_OK) fmt="Managed inbounds are present in the config profile" ;;
            RWX_NODE_BIND_OK) fmt="Managed inbounds are bound to node %s" ;;
            RWX_SQUAD_OK) fmt="Default squad includes the managed inbounds and qWDTT" ;;
            RWX_HOSTS_OK) fmt="Subscription hosts are in place for this node" ;;
            RWX_QWDTT_OK) fmt="qWDTT sidecar is assigned to this node; autoVkHash is enabled in the panel" ;;
            RWX_UFW_INBOUNDS_OK) fmt="Managed inbound ports opened in ufw: %s" ;;
            RWX_WL_TURNKEY_ASK) fmt="Add RU whitelist DIRECT routing (gov, banks, marketplaces go direct)? Only for a node inside Russia" ;;
            RWX_WL_HINT) fmt="RU whitelist DIRECT routing is for a profile on a node inside Russia; foreign nodes do not need it" ;;
            RWX_WL_PICK_PROFILE) fmt="Select a config profile:" ;;
            RWX_WL_APPLIED) fmt="RU whitelist DIRECT rule is in place in profile %s" ;;
            RWX_WL_REMOVED) fmt="RU whitelist DIRECT rule removed from profile %s" ;;
            RWX_WL_UNCHANGED) fmt="Routing of profile %s is already up to date, nothing changed" ;;
            RWX_WL_NOT_FOUND) fmt="Profile %s has no RU whitelist DIRECT rule" ;;
            RWX_WL_REMOVE_MENU) fmt="Remove only the RU whitelist rule from a profile" ;;
            RWX_ROUTING_BACKUP_SAVED) fmt="Routing backup saved: %s" ;;
            RWX_ROLLBACK_TITLE) fmt="Routing rollback" ;;
            RWX_ROLLBACK_FROM_BACKUP) fmt="Restore routing from a backup" ;;
            RWX_ROLLBACK_NONE) fmt="No routing backups in %s" ;;
            RWX_ROLLBACK_CONFIRM) fmt="Restore routing of profile %s from %s? Inbounds and outbounds stay as they are" ;;
            RWX_ROLLBACK_OK) fmt="Routing of profile %s restored from %s" ;;
            MANAGE_PANEL_NODE_PROMPT) fmt="Select action (0-%s):" ;;
            EXIT) fmt="Exit" ;;
            *) fmt="$key" ;;
        esac
    fi
    if [ "$#" -gt 0 ]; then
        # shellcheck disable=SC2059
        printf "$fmt" "$@"
    else
        printf '%s' "$fmt"
    fi
}

rwx_is_remnawave_x_edition() {
    if [ -z "${REMN_EDITION:-}" ] && type load_remn_edition >/dev/null 2>&1; then
        load_remn_edition
    fi
    [ "${REMN_EDITION:-}" = "custom" ]
}

rwx_is_ipv4() {
    [[ "${1:-}" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]]
}

rwx_is_private_address() {
    local a="${1:-}"
    # Strip brackets from [::1] but keep host:port only when the host is IPv4.
    a="${a##*[}"
    a="${a%%]*}"
    local al
    al=$(printf '%s' "$a" | tr '[:upper:]' '[:lower:]')
    [ -z "$al" ] && return 0
    [ "$al" = "localhost" ] && return 0
    # host:port where host is IPv4 (do not treat the colon as IPv6)
    if [[ "$al" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}:[0-9]+$ ]]; then
        al="${al%%:*}"
    fi
    [ "$al" = "::1" ] && return 0
    if rwx_is_ipv4 "$al"; then
        [[ "$al" =~ ^127\. ]] && return 0
        [[ "$al" =~ ^10\. ]] && return 0
        [[ "$al" =~ ^192\.168\. ]] && return 0
        [[ "$al" =~ ^172\.(1[6-9]|2[0-9]|3[01])\. ]] && return 0
        [[ "$al" =~ ^0\. ]] && return 0
        return 1
    fi
    # IPv6 (has colons): loopback, ULA, link-local. Hostnames are public.
    if [[ "$al" == *:* ]]; then
        local host="${al%%,*}"
        host="${host%%/*}"
        [ "$host" = "::1" ] && return 0
        [[ "$host" =~ ^fe80: ]] && return 0
        [[ "$host" =~ ^f[cd] ]] && return 0
        return 1
    fi
    return 1
}

rwx_is_uuid() {
    [[ "${1:-}" =~ ^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$ ]]
}

rwx_api() {
    local method="$1" path="$2" body="${3:-}"
    make_api_request "$method" "http://${RWX_API_HOST}${path}" "$RWX_API_TOKEN" "$body"
}

rwx_sshd_ports() {
    local ports="" f
    if [ -f /etc/ssh/sshd_config ]; then
        ports=$(awk 'tolower($1)=="port" {print $2}' /etc/ssh/sshd_config 2>/dev/null)
    fi
    if [ -d /etc/ssh/sshd_config.d ]; then
        for f in /etc/ssh/sshd_config.d/*.conf; do
            [ -f "$f" ] || continue
            ports="$ports $(awk 'tolower($1)=="port" {print $2}' "$f" 2>/dev/null)"
        done
    fi
    printf '%s\n' $ports $RWX_RESERVED_PORTS
}

rwx_port_taken() {
    local port="$1"
    local taken="$2"
    printf '%s\n' $taken | grep -qx "$port"
}

# Pick an unused port, starting at $start, skipping reserved + already used.
rwx_pick_port() {
    local start="$1"
    local taken="$2"
    local p="$start" i
    for i in $(seq 0 200); do
        p=$((start + i))
        if [ "$p" -gt 65535 ]; then
            break
        fi
        if rwx_port_taken "$p" "$taken"; then
            continue
        fi
        echo "$p"
        return 0
    done
    for p in $(seq 10001 10100); do
        if rwx_port_taken "$p" "$taken"; then
            continue
        fi
        echo "$p"
        return 0
    done
    return 1
}

rwx_ufw_allow_port() {
    local port="$1" proto="$2" comment="$3"
    command -v ufw >/dev/null 2>&1 || return 0
    ufw allow "${port}/${proto}" comment "$comment" >/dev/null 2>&1 || true
}

# Self-signed TLS material for Hysteria (Xray requires TLS). Printed as
# JSON {certificate,key} arrays of PEM lines — never logged.
rwx_selfsigned_tls_json() {
    local domain="$1"
    local dir cert key json
    dir=$(mktemp -d) || return 1
    # shellcheck disable=SC2064
    trap 'rm -rf "$dir"' RETURN
    cert="$dir/cert.pem"
    key="$dir/key.pem"
    if ! openssl req -x509 -newkey rsa:2048 -sha256 -days 825 -nodes \
        -keyout "$key" -out "$cert" \
        -subj "/CN=$domain" \
        -addext "subjectAltName=DNS:$domain" >/dev/null 2>&1; then
        rm -rf "$dir"
        trap - RETURN
        return 1
    fi
    json=$(jq -n --rawfile cert "$cert" --rawfile key "$key" '{
        certificate: ($cert | rtrimstr("\n") | split("\n")),
        key: ($key | rtrimstr("\n") | split("\n"))
    }')
    rm -rf "$dir"
    trap - RETURN
    printf '%s' "$json"
}

rwx_find_node() {
    local nodes_json="$1"
    local want_uuid="${2:-}"
    local jq_prog
    jq_prog='
        def items:
            if type=="array" then .
            elif .response|type=="array" then .response
            else (.response.nodes // .nodes // []) end;
        items
    '
    if rwx_is_uuid "$want_uuid"; then
        echo "$nodes_json" | jq -c --arg u "$want_uuid" "$jq_prog | map(select(.uuid==\$u)) | first // empty"
        return
    fi
    echo "$nodes_json" | jq -c "$jq_prog |
        (map(select(.name==\"Steal\")) | first)
        // (if length==1 then .[0] else empty end)
        // first
        // empty"
}

rwx_profile_has_proto() {
    local config_json="$1" proto="$2"
    echo "$config_json" | jq -e --arg p "$proto" '
        [.inbounds[]? | .protocol] | index($p)
    ' >/dev/null 2>&1
}

# Build the three extra inbounds if a protocol is missing. $taken_ports is
# a whitespace list. Prints the new inbounds as a JSON array (possibly empty).
rwx_build_missing_inbounds() {
    local config_json="$1"
    local public_host="$2"
    local taken="$3"
    local missing_json="[]"
    local port tls cert_json

    if ! rwx_profile_has_proto "$config_json" "trojan"; then
        port=$(rwx_pick_port 8443 "$taken") || return 1
        taken="$taken $port"
        missing_json=$(jq -nc --argjson acc "$missing_json" --argjson port "$port" '
            $acc + [{
                tag: "RWX_trojan",
                port: $port,
                protocol: "trojan",
                settings: { clients: [] },
                sniffing: { enabled: true, destOverride: ["http","tls","quic"] }
            }]
        ')
    fi
    if ! rwx_profile_has_proto "$config_json" "shadowsocks"; then
        port=$(rwx_pick_port 8388 "$taken") || return 1
        taken="$taken $port"
        missing_json=$(jq -nc --argjson acc "$missing_json" --argjson port "$port" '
            $acc + [{
                tag: "RWX_shadowsocks",
                port: $port,
                protocol: "shadowsocks",
                settings: { method: "chacha20-ietf-poly1305", clients: [], network: "tcp,udp" },
                sniffing: { enabled: true, destOverride: ["http","tls","quic"] }
            }]
        ')
    fi
    if ! rwx_profile_has_proto "$config_json" "hysteria"; then
        port=$(rwx_pick_port 8447 "$taken") || return 1
        taken="$taken $port"
        cert_json=$(rwx_selfsigned_tls_json "$public_host") || return 1
        missing_json=$(jq -nc --argjson acc "$missing_json" --argjson port "$port" --argjson tls "$cert_json" '
            $acc + [{
                tag: "RWX_hysteria2",
                port: $port,
                protocol: "hysteria",
                settings: { clients: [], version: 2 },
                sniffing: { enabled: true, destOverride: ["http","tls","quic"] },
                streamSettings: {
                    network: "hysteria",
                    security: "tls",
                    tlsSettings: { certificates: [ $tls ] }
                }
            }]
        ')
    fi
    printf '%s' "$missing_json"
    # Also print the final taken ports for the caller via a global.
    RWX_TAKEN_PORTS="$taken"
}

rwx_inbound_uuids_by_proto() {
    local inbounds_json="$1"
    # Prefer entity inbounds (uuid + type/protocol). Fall back to raw.
    echo "$inbounds_json" | jq -c '
        def proto: (.type // .protocol // "");
        [ .[]? | select(proto=="vless" or proto=="trojan" or proto=="shadowsocks" or proto=="hysteria")
          | {uuid, tag, protocol: proto, port} ]
    '
}

rwx_host_exists_for_inbound() {
    local hosts_json="$1" inbound_uuid="$2" node_uuid="$3"
    echo "$hosts_json" | jq -e --arg ib "$inbound_uuid" --arg n "$node_uuid" '
        def items:
            if type=="array" then .
            elif .response|type=="array" then .response
            else (.response.hosts // .hosts // []) end;
        items | map(select(
            (.isQwdtt|not)
            and ((.inbound.configProfileInboundUuid // "") == $ib)
            and (
                (($n|length)==0)
                or ((.nodes // [])|length==0)
                or ((.nodes // []) | map(if type=="object" then .uuid else . end) | index($n))
            )
        )) | length > 0
    ' >/dev/null 2>&1
}

rwx_qwdtt_host_exists() {
    local hosts_json="$1" node_uuid="$2"
    echo "$hosts_json" | jq -e --arg n "$node_uuid" '
        def items:
            if type=="array" then .
            elif .response|type=="array" then .response
            else (.response.hosts // .hosts // []) end;
        def nodeid: if type=="object" then .uuid else . end;
        items | map(select((.isQwdtt==true) and (
            ($n|length)==0 or ((.nodes // []) | map(nodeid) | index($n))
        ))) | length > 0
    ' >/dev/null 2>&1
}

# Main entry. Returns 0 even on skip; non-zero only for unexpected errors
# the caller may choose to ignore so the rest of the install can finish.
provision_remnawave_x_turnkey() {
    local domain_url="$1"
    local token="$2"
    local public_host="$3"
    local node_uuid="${4:-${CREATED_NODE_UUID:-}}"
    local inbound_mode="${5:-managed}"

    if ! rwx_is_remnawave_x_edition; then
        return 0
    fi
    if [ -z "$domain_url" ] || [ -z "$token" ]; then
        return 0
    fi

    RWX_API_HOST="$domain_url"
    RWX_API_TOKEN="$token"

    step_do "$(rwx_msg RWX_PROVISION_START)" 2>/dev/null || echo "$(rwx_msg RWX_PROVISION_START)"

    if ! provision_remnawave_x_turnkey_body "$public_host" "$node_uuid" "$inbound_mode"; then
        local reason="${RWX_LAST_ERROR:-unknown error}"
        echo -e "${COLOR_YELLOW}$(rwx_msg RWX_PROVISION_FAIL "$reason")${COLOR_RESET}"
        return 1
    fi
    step_ok "$(rwx_msg RWX_PROVISION_OK)" 2>/dev/null || echo -e "${COLOR_GREEN}$(rwx_msg RWX_PROVISION_OK)${COLOR_RESET}"
    # Optional, default No: RU whitelist DIRECT routing on a picked profile.
    rwx_offer_ru_whitelist || true
    return 0
}

provision_remnawave_x_turnkey_body() {
    local public_host="$1"
    local node_uuid="$2"
    local inbound_mode="${3:-managed}"
    RWX_LAST_ERROR=""

    local nodes_json node_json node_name profile_uuid
    nodes_json=$(rwx_api GET /api/nodes) || { RWX_LAST_ERROR="could not list nodes"; return 1; }
    node_json=$(rwx_find_node "$nodes_json" "$node_uuid")
    if [ -z "$node_json" ] || [ "$node_json" = "null" ]; then
        RWX_LAST_ERROR="no node to bind"
        return 1
    fi
    node_uuid=$(echo "$node_json" | jq -r '.uuid')
    node_name=$(echo "$node_json" | jq -r '.name // "Steal"')
    profile_uuid=$(echo "$node_json" | jq -r '.configProfile.activeConfigProfileUuid // empty')
    if ! rwx_is_uuid "$node_uuid" || ! rwx_is_uuid "$profile_uuid"; then
        RWX_LAST_ERROR="node has no config profile"
        return 1
    fi

    if [ -z "$public_host" ] || rwx_is_private_address "$public_host"; then
        local node_addr
        node_addr=$(echo "$node_json" | jq -r '.address // empty')
        if [ -n "$node_addr" ] && ! rwx_is_private_address "$node_addr"; then
            public_host="$node_addr"
        elif [ -n "$public_host" ]; then
            echo -e "${COLOR_YELLOW}$(rwx_msg RWX_PROVISION_PRIVATE "$public_host")${COLOR_RESET}"
            public_host=""
        fi
    fi

    local profiles_json config_json taken extra_json new_config
    profiles_json=$(rwx_api GET /api/config-profiles) || { RWX_LAST_ERROR="could not read config profiles"; return 1; }
    config_json=$(echo "$profiles_json" | jq -c --arg u "$profile_uuid" '
        (.response.configProfiles // .response // []) | map(select(.uuid==$u)) | first | .config // empty
    ')
    if [ -z "$config_json" ] || [ "$config_json" = "null" ]; then
        local one
        one=$(rwx_api GET "/api/config-profiles/$profile_uuid") || true
        config_json=$(echo "$one" | jq -c '.response.config // .config // empty')
    fi
    if [ -z "$config_json" ] || [ "$config_json" = "null" ]; then
        RWX_LAST_ERROR="config profile has no Xray config"
        return 1
    fi

    taken="$(rwx_sshd_ports) $(echo "$config_json" | jq -r '[.inbounds[]? | .port] | join(" ")')"
    RWX_TAKEN_PORTS="$taken"
    # Installation has already created the single VLESS Reality inbound.
    # Only explicit managed provisioning adds optional Xray protocols.
    extra_json="[]"
    if [ "$inbound_mode" = "managed" ]; then
        extra_json=$(rwx_build_missing_inbounds "$config_json" "${public_host:-localhost}" "$taken") || {
            RWX_LAST_ERROR="could not build managed inbounds"
            return 1
        }
        taken="${RWX_TAKEN_PORTS:-$taken}"
    fi

    if [ "$extra_json" != "[]" ]; then
        new_config=$(jq -c --argjson extra "$extra_json" '.inbounds += $extra' <<<"$config_json")
        local patch body resp
        body=$(jq -nc --arg u "$profile_uuid" --argjson config "$new_config" '{uuid:$u, config:$config}')
        resp=$(rwx_api PATCH /api/config-profiles "$body")
        if ! echo "$resp" | jq -e '.response.uuid // .response.config' >/dev/null 2>&1; then
            RWX_LAST_ERROR="could not update the config profile"
            return 1
        fi
        config_json=$(echo "$resp" | jq -c '.response.config // empty')
        [ -n "$config_json" ] && [ "$config_json" != "null" ] || config_json="$new_config"
    fi
    step_ok "$(rwx_msg RWX_INBOUNDS_OK)" 2>/dev/null || true

    # Refresh entity inbounds (uuids) from the profile.
    profiles_json=$(rwx_api GET /api/config-profiles)
    local entity_inbounds managed
    entity_inbounds=$(echo "$profiles_json" | jq -c --arg u "$profile_uuid" '
        (.response.configProfiles // .response // []) | map(select(.uuid==$u)) | first | .inbounds // []
    ')
    managed=$(rwx_inbound_uuids_by_proto "$entity_inbounds")
    local managed_uuids
    managed_uuids=$(echo "$managed" | jq -c '[.[].uuid]')
    if [ "$(echo "$managed_uuids" | jq 'length')" -lt 1 ]; then
        RWX_LAST_ERROR="no managed inbounds on the profile"
        return 1
    fi

    local existing_active union_inbounds
    existing_active=$(echo "$node_json" | jq -c '[.configProfile.activeInbounds[]? | if type=="object" then .uuid else . end]')
    union_inbounds=$(jq -nc --argjson a "$existing_active" --argjson b "$managed_uuids" '$a + $b | unique')
    local need_bind
    need_bind=$(jq -ne --argjson a "$existing_active" --argjson b "$managed_uuids" '
        ($b - $a) | length > 0
    ' >/dev/null 2>&1 && echo 1 || echo 0)
    if [ "$need_bind" = "1" ]; then
        local nbody nresp
        nbody=$(jq -nc --arg u "$node_uuid" --arg p "$profile_uuid" --argjson ib "$union_inbounds" \
            '{uuid:$u, configProfile:{activeConfigProfileUuid:$p, activeInbounds:$ib}}')
        nresp=$(rwx_api PATCH /api/nodes "$nbody")
        if ! echo "$nresp" | jq -e '.response.uuid' >/dev/null 2>&1; then
            RWX_LAST_ERROR="could not bind inbounds to the node"
            return 1
        fi
    fi
    step_ok "$(rwx_msg RWX_NODE_BIND_OK "$node_name")" 2>/dev/null || true

    if ! rwx_ensure_squad "$managed_uuids"; then
        return 1
    fi
    step_ok "$(rwx_msg RWX_SQUAD_OK)" 2>/dev/null || true

    if [ -n "$public_host" ]; then
        if ! rwx_ensure_hosts "$public_host" "$profile_uuid" "$node_uuid" "$node_name" "$managed"; then
            return 1
        fi
        step_ok "$(rwx_msg RWX_HOSTS_OK)" 2>/dev/null || true
    fi

    if ! rwx_ensure_qwdtt "$public_host" "$node_uuid"; then
        return 1
    fi

    # Open chosen managed ports (and qWDTT, already opened elsewhere — safe to retry).
    if [ -n "$extra_json" ] && [ "$extra_json" != "[]" ]; then
        local p proto comment opened=""
        while IFS=$'\t' read -r proto p; do
            [ -n "$p" ] || continue
            comment="Remnawave X $proto"
            case "$proto" in
                hysteria)
                    rwx_ufw_allow_port "$p" udp "$comment"
                    ;;
                shadowsocks)
                    rwx_ufw_allow_port "$p" tcp "$comment"
                    rwx_ufw_allow_port "$p" udp "$comment"
                    ;;
                *)
                    rwx_ufw_allow_port "$p" tcp "$comment"
                    ;;
            esac
            opened="$opened $proto:$p"
        done < <(echo "$extra_json" | jq -r '.[] | [.protocol, (.port|tostring)] | @tsv')
        command -v ufw >/dev/null 2>&1 && ufw reload >/dev/null 2>&1 || true
        [ -n "$opened" ] && echo "$(rwx_msg RWX_UFW_INBOUNDS_OK "$opened")"
    fi

    return 0
}

rwx_ensure_squad() {
    local managed_uuids="$1"
    local squads_json
    squads_json=$(rwx_api GET /api/internal-squads) || { RWX_LAST_ERROR="could not list squads"; return 1; }

    local pick
    pick=$(echo "$squads_json" | jq -c --argjson need "$managed_uuids" '
        def items: .response.internalSquads // .response // [];
        def ibs: [(.inbounds // [])[] | if type=="object" then .uuid else . end];
        def isdef: ((.name // "") | ascii_downcase) as $n | ($n=="default" or $n=="remnawave x");
        (items | map(select(isdef)) | first)
        // (if (items|length)==1 then items[0] else empty end)
        // (items | map(select((ibs - $need | length)==0 and ($need|length)>0)) | first)
        // empty
    ')

    if [ -z "$pick" ] || [ "$pick" = "null" ]; then
        local body resp
        body=$(jq -nc --argjson ib "$managed_uuids" '{name:"Remnawave X", inbounds:$ib, includeQwdtt:true}')
        resp=$(rwx_api POST /api/internal-squads "$body")
        if ! echo "$resp" | jq -e '.response.uuid' >/dev/null 2>&1; then
            RWX_LAST_ERROR="could not create the default squad"
            return 1
        fi
        return 0
    fi

    local suuid existing merged include already
    suuid=$(echo "$pick" | jq -r '.uuid')
    existing=$(echo "$pick" | jq -c '[.inbounds[]? | if type=="object" then .uuid else . end]')
    merged=$(jq -nc --argjson a "$existing" --argjson b "$managed_uuids" '$a + $b | unique')
    include=$(echo "$pick" | jq -r '.includeQwdtt // false')
    already=$(jq -ne --argjson a "$existing" --argjson b "$managed_uuids" '($b-$a|length)==0' >/dev/null 2>&1 && echo 1 || echo 0)
    if [ "$already" = "1" ] && [ "$include" = "true" ]; then
        return 0
    fi
    local body resp
    body=$(jq -nc --arg u "$suuid" --argjson ib "$merged" '{uuid:$u, inbounds:$ib, includeQwdtt:true}')
    resp=$(rwx_api PATCH /api/internal-squads "$body")
    if ! echo "$resp" | jq -e '.response.uuid' >/dev/null 2>&1; then
        RWX_LAST_ERROR="could not update the default squad"
        return 1
    fi
    return 0
}

rwx_ensure_hosts() {
    local public_host="$1" profile_uuid="$2" node_uuid="$3" node_name="$4" managed="$5"
    local hosts_json
    hosts_json=$(rwx_api GET /api/hosts) || { RWX_LAST_ERROR="could not list hosts"; return 1; }

    local item uuid proto port remark body resp sni fingerprint
    while IFS= read -r item; do
        [ -n "$item" ] || continue
        uuid=$(echo "$item" | jq -r '.uuid')
        proto=$(echo "$item" | jq -r '.protocol')
        port=$(echo "$item" | jq -r '.port')
        if rwx_host_exists_for_inbound "$hosts_json" "$uuid" "$node_uuid"; then
            continue
        fi
        # A socket-backed inbound has no public port. Leave its existing
        # routing alone; creating a host requires a configured public port.
        if ! [[ "$port" =~ ^[1-9][0-9]{0,4}$ ]] || (( port > 65535 )); then
            printf '%s\n' "Skipping ${proto} host: inbound has no valid numeric port."
            continue
        fi
        case "$proto" in
            vless) remark="$node_name · VLESS Reality" ;;
            trojan) remark="$node_name · Trojan" ;;
            shadowsocks) remark="$node_name · Shadowsocks" ;;
            hysteria) remark="$node_name · Hysteria2" ;;
            *) remark="$node_name · $proto" ;;
        esac
        sni="$public_host"
        fingerprint="firefox"
        if [ "$proto" = "shadowsocks" ]; then
            sni=""
            fingerprint=""
        fi
        body=$(jq -n \
            --arg cu "$profile_uuid" --arg iu "$uuid" \
            --arg remark "$remark" --arg address "$public_host" \
            --argjson port "$port" --arg sni "$sni" --arg fp "$fingerprint" \
            --arg node "$node_uuid" \
            '{
                inbound: {configProfileUuid:$cu, configProfileInboundUuid:$iu},
                remark:$remark,
                address:$address,
                port:$port,
                path:"",
                sni: (if $sni=="" then null else $sni end),
                host:"",
                alpn:null,
                fingerprint: (if $fp=="" then null else $fp end),
                isDisabled:false,
                securityLayer:"DEFAULT",
                nodes:[$node]
            }')
        resp=$(rwx_api POST /api/hosts "$body")
        if ! echo "$resp" | jq -e '.response.uuid' >/dev/null 2>&1; then
            RWX_LAST_ERROR="could not create a $proto host"
            return 1
        fi
        hosts_json=$(echo "$hosts_json" | jq -c --argjson h "$(echo "$resp" | jq -c '.response')" '
            if type=="array" then . + [$h]
            elif .response|type=="array" then .response += [$h] | .
            else .
            end
        ')
    done < <(echo "$managed" | jq -c '.[]')

    if ! rwx_qwdtt_host_exists "$hosts_json" "$node_uuid"; then
        if rwx_is_private_address "$public_host"; then
            return 0
        fi
        body=$(jq -n \
            --arg remark "$node_name · qWDTT" \
            --arg address "$public_host" \
            --argjson port "$RWX_QWDTT_PORT" \
            --arg node "$node_uuid" \
            '{
                isQwdtt:true,
                remark:$remark,
                address:$address,
                port:$port,
                isDisabled:false,
                nodes:[$node]
            }')
        resp=$(rwx_api POST /api/hosts "$body")
        if ! echo "$resp" | jq -e '.response.uuid' >/dev/null 2>&1; then
            RWX_LAST_ERROR="could not create the qWDTT host"
            return 1
        fi
    fi
    return 0
}

rwx_ensure_qwdtt() {
    local public_host="$1" node_uuid="$2"
    local view
    view=$(rwx_api GET /api/qwdtt)
    if ! echo "$view" | jq -e '.response' >/dev/null 2>&1; then
        RWX_LAST_ERROR="could not read qWDTT settings"
        return 1
    fi

    local sub_now nodes_now enabled auto
    sub_now=$(echo "$view" | jq -r '.response.subHost // ""')
    nodes_now=$(echo "$view" | jq -c '.response.nodeUuids // []')
    enabled=$(echo "$view" | jq -r '.response.enabled // false')
    auto=$(echo "$view" | jq -r '.response.autoVkHash // false')

    local merged_nodes want_sub body resp need_patch=0
    merged_nodes=$(jq -nc --argjson a "$nodes_now" --arg n "$node_uuid" '$a + [$n] | unique')
    want_sub="$sub_now"
    if [ -z "$sub_now" ] && [ -n "$public_host" ] && ! rwx_is_private_address "$public_host"; then
        want_sub="$public_host"
    fi
    if [ "$enabled" != "true" ] || [ "$auto" != "true" ]; then
        need_patch=1
    fi
    if ! jq -ne --argjson a "$nodes_now" --arg n "$node_uuid" '$a|index($n)' >/dev/null 2>&1; then
        need_patch=1
    fi
    if [ "$want_sub" != "$sub_now" ]; then
        need_patch=1
    fi
    if [ "$need_patch" = "1" ]; then
        body=$(jq -n --argjson nodes "$merged_nodes" --arg sub "$want_sub" '{
            enabled:true,
            autoVkHash:true,
            nodeUuids:$nodes,
            syncNodes:true
        } + (if $sub=="" then {} else {subHost:$sub} end)')
        resp=$(rwx_api PATCH /api/qwdtt "$body")
        if ! echo "$resp" | jq -e '.response' >/dev/null 2>&1; then
            RWX_LAST_ERROR="could not update qWDTT settings"
            return 1
        fi
        view="$resp"
    fi
    step_ok "$(rwx_msg RWX_QWDTT_OK)" 2>/dev/null || true
    return 0
}

# Automatic installer and add-node path: do not create optional Xray inbounds.
# A missing module or a provision error does not abort a successful install.
run_remnawave_x_turnkey() {
    local domain_url="$1" token="$2" public_host="$3" node_uuid="${4:-}"
    if ! type provision_remnawave_x_turnkey >/dev/null 2>&1; then
        if type load_provision_remnawave_x_module >/dev/null 2>&1; then
            load_provision_remnawave_x_module true || {
                echo -e "${COLOR_YELLOW}$(rwx_msg RWX_PROVISION_FAIL "module not loaded")${COLOR_RESET}"
                return 0
            }
        fi
    fi
    if ! type provision_remnawave_x_turnkey >/dev/null 2>&1; then
        return 0
    fi
    provision_remnawave_x_turnkey "$domain_url" "$token" "$public_host" "$node_uuid" existing-only || true
}

# Public node domain saved on a combined panel+node box (Caddy compose
# or the nginx selfsteal server_name). Used when turnkey setup is run
# later from the menu and SELFSTEAL_DOMAIN is no longer in the shell.
rwx_local_public_host() {
    local dir="${1:-/opt/remnawave}"
    local val="" panel="" sub="" conf name

    if [ -f "$dir/docker-compose.yml" ]; then
        val=$(sed -n -E 's/.*SELF_STEAL_DOMAIN=//p' "$dir/docker-compose.yml" | head -n1 | tr -d ' "\047')
        if [ -n "$val" ] && [[ "$val" != *'${'* ]]; then
            printf '%s' "$val"
            return 0
        fi
    fi
    if [ -f "$dir/.env" ]; then
        val=$(sed -n -E 's/^(SELFSTEAL_DOMAIN|SELF_STEAL_DOMAIN)=//p' "$dir/.env" | head -n1 | tr -d ' "\047')
        if [ -n "$val" ] && [[ "$val" != *'${'* ]]; then
            printf '%s' "$val"
            return 0
        fi
        panel=$(sed -n 's/^PANEL_DOMAIN=//p' "$dir/.env" | head -n1 | tr -d ' "\047')
        sub=$(sed -n 's/^SUB_PUBLIC_DOMAIN=//p' "$dir/.env" | head -n1 | tr -d ' "\047')
    fi
    conf="$dir/nginx.conf"
    if [ -f "$conf" ]; then
        while read -r name; do
            [ -n "$name" ] || continue
            [ "$name" = "_" ] && continue
            [ -n "$panel" ] && [ "$name" = "$panel" ] && continue
            [ -n "$sub" ] && [ "$name" = "$sub" ] && continue
            printf '%s' "$name"
            return 0
        done < <(awk '/^[[:space:]]*server_name[[:space:]]+/ {
            for (i = 2; i <= NF; i++) {
                gsub(/;$/, "", $i)
                if ($i != "" && $i != "_") print $i
            }
        }' "$conf")
    fi
    return 1
}

# Main-menu / Manage panel entry: run the existing turnkey setup on a
# panel that is already installed. Does not reinstall, does not create a
# test user, and does not generate VK hashes.
manage_remnawave_x_turnkey() {
    if ! type panel_is_installed >/dev/null 2>&1 || ! panel_is_installed; then
        echo -e "${COLOR_YELLOW}$(rwx_msg RWX_PROVISION_NO_PANEL)${COLOR_RESET}"
        return 0
    fi
    if type load_edition_module >/dev/null 2>&1; then
        load_edition_module || true
    fi
    if ! rwx_is_remnawave_x_edition; then
        echo -e "${COLOR_YELLOW}$(rwx_msg RWX_PROVISION_SKIP)${COLOR_RESET}"
        return 0
    fi
    if type load_api_module >/dev/null 2>&1; then
        load_api_module || {
            echo -e "${COLOR_YELLOW}$(rwx_msg RWX_PROVISION_FAIL "API module not loaded")${COLOR_RESET}"
            return 0
        }
    fi
    if ! type get_panel_token >/dev/null 2>&1 || ! get_panel_token; then
        echo -e "${COLOR_YELLOW}$(rwx_msg RWX_PROVISION_FAIL "could not authenticate with the panel")${COLOR_RESET}"
        return 0
    fi
    local token domain_url public_host
    token=$(cat "${TOKEN_FILE:-}" 2>/dev/null || true)
    domain_url="127.0.0.1:3000"
    if [ -z "$token" ]; then
        echo -e "${COLOR_YELLOW}$(rwx_msg RWX_PROVISION_FAIL "could not authenticate with the panel")${COLOR_RESET}"
        return 0
    fi
    public_host="$(rwx_local_public_host || true)"
    provision_remnawave_x_turnkey "$domain_url" "$token" "$public_host" || true
}

# --- RU whitelist DIRECT routing + routing backups / rollback -----------------
#
# One routing rule sends Russian "white list" services (state services,
# banks, marketplaces, carriers, ...) straight out through DIRECT. It is
# meant for a profile on a node INSIDE Russia (a RU entry node that sends
# everything else into bridges); a foreign node does not need it.
#
# The rule carries only standard Xray fields (domain + outboundTag), no
# marker key: it is recognised structurally — a DIRECT rule whose domain
# list contains one of the anchor entries below. Edit the two lists here.
RWX_RU_WHITELIST_GEOSITE=(
    "geosite:category-gov-ru"
    "geosite:category-bank-ru"
    "geosite:sber"
    "geosite:tbank-ru"
    "geosite:yandex"
    "geosite:vk"
    "geosite:mailru-group"
    "geosite:ozon"
    "geosite:wildberries"
    "geosite:avito"
    "geosite:category-retail-ru"
    "geosite:mts-ru"
    "geosite:t2-ru"
    "geosite:rutube"
)
RWX_RU_WHITELIST_DOMAINS=(
    "domain:gosuslugi.ru"
    "domain:nalog.ru"
    "domain:megafon.ru"
    "domain:beeline.ru"
    "domain:rzd.ru"
    "domain:aeroflot.ru"
    "domain:rambler.ru"
    "domain:hh.ru"
    "domain:pochta.ru"
    "domain:rt.ru"
    "domain:gismeteo.ru"
    "domain:ivi.ru"
    "domain:kaspersky.ru"
    "domain:tutu.ru"
    "domain:rustore.ru"
)
# Any of these inside a DIRECT rule's domain list marks the rule as ours.
RWX_RU_WHITELIST_ANCHORS='["geosite:category-gov-ru","domain:gosuslugi.ru"]'
RWX_ROUTING_BACKUP_DIR="${RWX_ROUTING_BACKUP_DIR:-/opt/remnawave/backup/routing}"
RWX_DIRECT_TAG="DIRECT"

rwx_ru_whitelist_json() {
    printf '%s\n' "${RWX_RU_WHITELIST_GEOSITE[@]}" "${RWX_RU_WHITELIST_DOMAINS[@]}" | jq -R . | jq -sc 'map(select(length > 0))'
}

# Pure jq transform: config JSON in, config JSON out. Only .routing.rules
# (and, when missing, a DIRECT freedom outbound) change.
#  - an existing whitelist rule is replaced in place (no duplicates);
#  - otherwise the rule goes right after the last geoip:private /
#    geosite:private / bittorrent BLOCK rule, i.e. before bridge
#    (vlessRoute) and any other routing rules.
rwx_routing_apply_whitelist() {
    local config_json="$1" list
    list=$(rwx_ru_whitelist_json) || return 1
    echo "$config_json" | jq -c --argjson list "$list" --argjson anchors "$RWX_RU_WHITELIST_ANCHORS" --arg direct "$RWX_DIRECT_TAG" '
        def is_wl: ((.outboundTag // "") == $direct)
            and ((.domain // []) | any(. as $d | $anchors | index($d)));
        def is_block: ((.outboundTag // "") | ascii_upcase) == "BLOCK"
            and (((.ip // []) | index("geoip:private"))
                 or ((.domain // []) | index("geosite:private"))
                 or ((.protocol // []) | index("bittorrent")));
        { domain: $list, outboundTag: $direct } as $rule
        | (.routing.rules // []) as $rules
        | ([$rules | to_entries[] | select(.value | is_wl) | .key]) as $wl
        | (if ($wl | length) > 0 then
               ($rules | to_entries | map(
                   if .key == $wl[0] then $rule
                   elif (.value | is_wl) then empty
                   else .value end))
           else
               ([$rules | to_entries[] | select(.value | is_block) | .key] | last) as $lb
               | (if $lb == null then 0 else $lb + 1 end) as $at
               | $rules[:$at] + [$rule] + $rules[$at:]
           end) as $new
        | (if ((.outbounds // []) | any((.tag // "") == $direct)) then .
           else .outbounds = ((.outbounds // []) + [{ tag: $direct, protocol: "freedom" }]) end)
        | .routing = ((.routing // {}) + { rules: $new })'
}

# Pure jq transform: drop only the whitelist rule(s).
rwx_routing_remove_whitelist() {
    local config_json="$1"
    echo "$config_json" | jq -c --argjson anchors "$RWX_RU_WHITELIST_ANCHORS" --arg direct "$RWX_DIRECT_TAG" '
        def is_wl: ((.outboundTag // "") == $direct)
            and ((.domain // []) | any(. as $d | $anchors | index($d)));
        if .routing.rules then .routing.rules |= map(select(is_wl | not)) else . end'
}

rwx_routing_has_whitelist() {
    echo "$1" | jq -e --argjson anchors "$RWX_RU_WHITELIST_ANCHORS" --arg direct "$RWX_DIRECT_TAG" '
        (.routing.rules // []) | any(((.outboundTag // "") == $direct)
            and ((.domain // []) | any(. as $d | $anchors | index($d))))' >/dev/null 2>&1
}

# Put a saved routing object back into a config (inbounds/outbounds stay
# as they are now). A backup of a profile without routing removes it.
rwx_routing_restore_into() {
    local config_json="$1" routing_json="$2"
    echo "$config_json" | jq -c --argjson r "$routing_json" 'if $r == null then del(.routing) else .routing = $r end'
}

# Save {uuid,name,timestamp,reason,routing} before a routing change.
# Prints the backup file path.
rwx_routing_backup() {
    local uuid="$1" name="$2" config_json="$3" reason="${4:-change}"
    local dir="$RWX_ROUTING_BACKUP_DIR" ts stamp file n=1
    mkdir -p "$dir" 2>/dev/null || return 1
    chmod 700 "$dir" 2>/dev/null || true
    ts=$(date -u +%Y-%m-%dT%H:%M:%SZ)
    # Nanoseconds keep same-second backups in order (newest-first sort).
    stamp=$(date -u +%Y%m%d-%H%M%S-%N)
    file="$dir/${stamp}_${uuid}.json"
    while [ -e "$file" ]; do
        n=$((n + 1))
        file="$dir/${stamp}-${n}_${uuid}.json"
    done
    echo "$config_json" | jq -c --arg u "$uuid" --arg name "$name" --arg ts "$ts" --arg reason "$reason" '{
        uuid: $u, name: $name, timestamp: $ts, reason: $reason, routing: (.routing // null)
    }' > "$file" 2>/dev/null || { rm -f "$file"; return 1; }
    chmod 600 "$file" 2>/dev/null || true
    printf '%s' "$file"
}

# Backups, newest first: "path<TAB>timestamp<TAB>name<TAB>reason" per line.
rwx_routing_backups_list() {
    local dir="$RWX_ROUTING_BACKUP_DIR" f
    [ -d "$dir" ] || return 0
    while IFS= read -r f; do
        [ -f "$f" ] || continue
        jq -r --arg f "$f" 'select(has("routing") and (.uuid|type)=="string")
            | [$f, (.timestamp // ""), (.name // ""), (.reason // "")] | @tsv' "$f" 2>/dev/null
    done < <(ls -1 "$dir"/*.json 2>/dev/null | sort -r)
}

# Fetch one profile: sets RWX_PROFILE_NAME / RWX_PROFILE_CONFIG.
rwx_profile_fetch() {
    local uuid="$1" resp
    RWX_PROFILE_NAME=""
    RWX_PROFILE_CONFIG=""
    resp=$(rwx_api GET /api/config-profiles) || true
    RWX_PROFILE_CONFIG=$(echo "$resp" | jq -c --arg u "$uuid" '
        (.response.configProfiles // .response // []) | map(select(.uuid==$u)) | first | .config // empty' 2>/dev/null)
    RWX_PROFILE_NAME=$(echo "$resp" | jq -r --arg u "$uuid" '
        (.response.configProfiles // .response // []) | map(select(.uuid==$u)) | first | .name // empty' 2>/dev/null)
    if [ -z "$RWX_PROFILE_CONFIG" ] || [ "$RWX_PROFILE_CONFIG" = "null" ]; then
        resp=$(rwx_api GET "/api/config-profiles/$uuid") || true
        RWX_PROFILE_CONFIG=$(echo "$resp" | jq -c '.response.config // empty' 2>/dev/null)
        RWX_PROFILE_NAME=$(echo "$resp" | jq -r '.response.name // empty' 2>/dev/null)
    fi
    if [ -z "$RWX_PROFILE_CONFIG" ] || [ "$RWX_PROFILE_CONFIG" = "null" ]; then
        RWX_LAST_ERROR="config profile has no Xray config"
        return 1
    fi
    return 0
}

rwx_profile_patch_config() {
    local uuid="$1" config_json="$2" body resp
    body=$(jq -nc --arg u "$uuid" --argjson config "$config_json" '{uuid:$u, config:$config}')
    resp=$(rwx_api PATCH /api/config-profiles "$body")
    if ! echo "$resp" | jq -e '.response.uuid // .response.config' >/dev/null 2>&1; then
        RWX_LAST_ERROR="could not update the config profile"
        return 1
    fi
    return 0
}

# Backup, transform, PATCH. $2 is apply | remove.
rwx_profile_routing_change() {
    local uuid="$1" action="$2" new_config backup
    rwx_profile_fetch "$uuid" || return 1
    case "$action" in
        apply) new_config=$(rwx_routing_apply_whitelist "$RWX_PROFILE_CONFIG") ;;
        remove)
            if ! rwx_routing_has_whitelist "$RWX_PROFILE_CONFIG"; then
                echo -e "${COLOR_YELLOW}$(rwx_msg RWX_WL_NOT_FOUND "$RWX_PROFILE_NAME")${COLOR_RESET}"
                return 0
            fi
            new_config=$(rwx_routing_remove_whitelist "$RWX_PROFILE_CONFIG")
            ;;
        *) RWX_LAST_ERROR="unknown routing action"; return 1 ;;
    esac
    if [ -z "$new_config" ] || [ "$new_config" = "null" ]; then
        RWX_LAST_ERROR="could not build the routing rules"
        return 1
    fi
    if [ "$(echo "$new_config" | jq -S -c .)" = "$(echo "$RWX_PROFILE_CONFIG" | jq -S -c .)" ]; then
        echo "$(rwx_msg RWX_WL_UNCHANGED "$RWX_PROFILE_NAME")"
        return 0
    fi
    backup=$(rwx_routing_backup "$uuid" "$RWX_PROFILE_NAME" "$RWX_PROFILE_CONFIG" "whitelist-$action") || {
        RWX_LAST_ERROR="could not save a routing backup in $RWX_ROUTING_BACKUP_DIR"
        return 1
    }
    echo "$(rwx_msg RWX_ROUTING_BACKUP_SAVED "$backup")"
    rwx_profile_patch_config "$uuid" "$new_config" || return 1
    if [ "$action" = "apply" ]; then
        echo -e "${COLOR_GREEN}$(rwx_msg RWX_WL_APPLIED "$RWX_PROFILE_NAME")${COLOR_RESET}"
    else
        echo -e "${COLOR_GREEN}$(rwx_msg RWX_WL_REMOVED "$RWX_PROFILE_NAME")${COLOR_RESET}"
    fi
    return 0
}

rwx_apply_ru_whitelist() { rwx_profile_routing_change "$1" apply; }
rwx_remove_ru_whitelist() { rwx_profile_routing_change "$1" remove; }

# Restore the routing saved in a backup file into its profile. The current
# routing is saved first, so a rollback can itself be rolled back.
rwx_routing_rollback() {
    local file="$1" uuid routing new_config backup
    if ! jq -e 'has("routing") and (.uuid|type)=="string"' "$file" >/dev/null 2>&1; then
        RWX_LAST_ERROR="not a routing backup: $file"
        return 1
    fi
    uuid=$(jq -r '.uuid' "$file")
    routing=$(jq -c '.routing' "$file")
    rwx_profile_fetch "$uuid" || return 1
    backup=$(rwx_routing_backup "$uuid" "$RWX_PROFILE_NAME" "$RWX_PROFILE_CONFIG" "pre-rollback") || {
        RWX_LAST_ERROR="could not save a routing backup in $RWX_ROUTING_BACKUP_DIR"
        return 1
    }
    echo "$(rwx_msg RWX_ROUTING_BACKUP_SAVED "$backup")"
    new_config=$(rwx_routing_restore_into "$RWX_PROFILE_CONFIG" "$routing") || return 1
    rwx_profile_patch_config "$uuid" "$new_config" || return 1
    echo -e "${COLOR_GREEN}$(rwx_msg RWX_ROLLBACK_OK "$RWX_PROFILE_NAME" "$(jq -r '.timestamp // ""' "$file")")${COLOR_RESET}"
    return 0
}

# Profile picker. Sets RWX_PICKED_PROFILE / RWX_PICKED_PROFILE_NAME.
# A single profile is picked without asking when $1 is "auto".
rwx_pick_profile() {
    local mode="${1:-ask}" resp entries=() entry i pick
    RWX_PICKED_PROFILE=""
    RWX_PICKED_PROFILE_NAME=""
    resp=$(rwx_api GET /api/config-profiles) || true
    while IFS= read -r entry; do
        [ -n "$entry" ] && entries+=("$entry")
    done < <(echo "$resp" | jq -r '(.response.configProfiles // .response // [])[]? | "\(.uuid)\t\(.name)"' 2>/dev/null)
    if [ "${#entries[@]}" -eq 0 ]; then
        RWX_LAST_ERROR="could not read config profiles"
        echo -e "${COLOR_YELLOW}$(rwx_msg RWX_PROVISION_FAIL "$RWX_LAST_ERROR")${COLOR_RESET}"
        return 1
    fi
    if [ "${#entries[@]}" -eq 1 ] && [ "$mode" = "auto" ]; then
        RWX_PICKED_PROFILE="${entries[0]%%$'\t'*}"
        RWX_PICKED_PROFILE_NAME="${entries[0]#*$'\t'}"
        return 0
    fi
    echo -e ""
    echo -e "${COLOR_GREEN}$(rwx_msg RWX_WL_PICK_PROFILE)${COLOR_RESET}"
    echo -e ""
    i=1
    for entry in "${entries[@]}"; do
        echo -e "${COLOR_YELLOW}${i}. ${entry#*$'\t'}${COLOR_RESET}"
        i=$((i + 1))
    done
    echo -e ""
    echo -e "${COLOR_YELLOW}0. $(rwx_msg EXIT)${COLOR_RESET}"
    echo -e ""
    reading "$(printf "$(rwx_msg MANAGE_PANEL_NODE_PROMPT)" "${#entries[@]}")" pick || return 1
    [ "$pick" = "0" ] && return 1
    if [ "$pick" -ge 1 ] 2>/dev/null && [ "$pick" -le "${#entries[@]}" ]; then
        RWX_PICKED_PROFILE="${entries[$((pick - 1))]%%$'\t'*}"
        RWX_PICKED_PROFILE_NAME="${entries[$((pick - 1))]#*$'\t'}"
        return 0
    fi
    return 1
}

# Yes only for an explicit y/yes/д/да; Enter or EOF means No.
rwx_ask_default_no() {
    local q="$1" ans=""
    reading "$q (y/N)" ans || return 1
    ans="${ans//[[:space:]]/}"
    case "${ans,,}" in
        y|yes|д|да) return 0 ;;
    esac
    return 1
}

# Optional turnkey step (default No). RWX_RU_WHITELIST=yes|no skips the
# question for unattended runs. Never fails the turnkey setup.
rwx_offer_ru_whitelist() {
    case "${RWX_RU_WHITELIST:-}" in
        no|n|0|false) return 0 ;;
        yes|y|1|true) ;;
        *)
            type reading >/dev/null 2>&1 || return 0
            rwx_ask_default_no "$(rwx_msg RWX_WL_TURNKEY_ASK)" || return 0
            ;;
    esac
    rwx_pick_profile auto || return 0
    if ! rwx_apply_ru_whitelist "$RWX_PICKED_PROFILE"; then
        echo -e "${COLOR_YELLOW}$(rwx_msg RWX_PROVISION_FAIL "${RWX_LAST_ERROR:-unknown error}")${COLOR_RESET}"
    fi
    return 0
}

# Shared menu prologue: panel present, API module and token loaded.
rwx_menu_api_ready() {
    if ! type panel_is_installed >/dev/null 2>&1 || ! panel_is_installed; then
        echo -e "${COLOR_YELLOW}$(rwx_msg RWX_PROVISION_NO_PANEL)${COLOR_RESET}"
        return 1
    fi
    if type load_api_module >/dev/null 2>&1; then
        load_api_module || {
            echo -e "${COLOR_YELLOW}$(rwx_msg RWX_PROVISION_FAIL "API module not loaded")${COLOR_RESET}"
            return 1
        }
    fi
    local token=""
    if type get_panel_token >/dev/null 2>&1 && get_panel_token; then
        token=$(cat "${TOKEN_FILE:-}" 2>/dev/null || true)
    fi
    if [ -z "$token" ]; then
        echo -e "${COLOR_YELLOW}$(rwx_msg RWX_PROVISION_FAIL "could not authenticate with the panel")${COLOR_RESET}"
        return 1
    fi
    RWX_API_HOST="127.0.0.1:3000"
    RWX_API_TOKEN="$token"
    return 0
}

# Menu: apply the whitelist rule to a picked profile.
manage_rwx_ru_whitelist() {
    rwx_menu_api_ready || return 0
    echo -e "${COLOR_GRAY}$(rwx_msg RWX_WL_HINT)${COLOR_RESET}"
    rwx_pick_profile || return 0
    if ! rwx_apply_ru_whitelist "$RWX_PICKED_PROFILE"; then
        echo -e "${COLOR_YELLOW}$(rwx_msg RWX_PROVISION_FAIL "${RWX_LAST_ERROR:-unknown error}")${COLOR_RESET}"
    fi
    return 0
}

# Menu: restore routing from a backup, or drop only the whitelist rule.
manage_rwx_routing_rollback() {
    rwx_menu_api_ready || return 0
    echo -e ""
    echo -e "${COLOR_GREEN}$(rwx_msg RWX_ROLLBACK_TITLE)${COLOR_RESET}"
    echo -e ""
    echo -e "${COLOR_YELLOW}1. $(rwx_msg RWX_ROLLBACK_FROM_BACKUP)${COLOR_RESET}"
    echo -e "${COLOR_YELLOW}2. $(rwx_msg RWX_WL_REMOVE_MENU)${COLOR_RESET}"
    echo -e ""
    echo -e "${COLOR_YELLOW}0. $(rwx_msg EXIT)${COLOR_RESET}"
    echo -e ""
    local opt
    reading "$(printf "$(rwx_msg MANAGE_PANEL_NODE_PROMPT)" 2)" opt || return 0
    case "$opt" in
        1) rwx_routing_rollback_menu ;;
        2)
            rwx_pick_profile || return 0
            if ! rwx_remove_ru_whitelist "$RWX_PICKED_PROFILE"; then
                echo -e "${COLOR_YELLOW}$(rwx_msg RWX_PROVISION_FAIL "${RWX_LAST_ERROR:-unknown error}")${COLOR_RESET}"
            fi
            ;;
    esac
    return 0
}

rwx_routing_rollback_menu() {
    local lines=() line i pick file ts name reason
    while IFS= read -r line; do
        [ -n "$line" ] && lines+=("$line")
    done < <(rwx_routing_backups_list)
    if [ "${#lines[@]}" -eq 0 ]; then
        echo -e "${COLOR_YELLOW}$(rwx_msg RWX_ROLLBACK_NONE "$RWX_ROUTING_BACKUP_DIR")${COLOR_RESET}"
        return 0
    fi
    echo -e ""
    i=1
    for line in "${lines[@]}"; do
        IFS=$'\t' read -r file ts name reason <<<"$line"
        echo -e "${COLOR_YELLOW}${i}. ${ts} — ${name}${COLOR_RESET} ${COLOR_GRAY}(${reason})${COLOR_RESET}"
        i=$((i + 1))
    done
    echo -e ""
    echo -e "${COLOR_YELLOW}0. $(rwx_msg EXIT)${COLOR_RESET}"
    echo -e ""
    reading "$(printf "$(rwx_msg MANAGE_PANEL_NODE_PROMPT)" "${#lines[@]}")" pick || return 0
    [ "$pick" = "0" ] && return 0
    if ! { [ "$pick" -ge 1 ] 2>/dev/null && [ "$pick" -le "${#lines[@]}" ]; }; then
        return 0
    fi
    IFS=$'\t' read -r file ts name reason <<<"${lines[$((pick - 1))]}"
    rwx_ask_default_no "$(rwx_msg RWX_ROLLBACK_CONFIRM "$name" "$ts")" || return 0
    if ! rwx_routing_rollback "$file"; then
        echo -e "${COLOR_YELLOW}$(rwx_msg RWX_PROVISION_FAIL "${RWX_LAST_ERROR:-unknown error}")${COLOR_RESET}"
    fi
    return 0
}
