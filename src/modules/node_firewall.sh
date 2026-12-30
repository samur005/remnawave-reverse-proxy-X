#!/bin/bash
# Idempotent node management-port (default 2222) firewall helper.
# Guarantees loopback (-i lo) is allowed BEFORE any DROP rule for the
# management port so SSH direct-tcpip to 127.0.0.1:2222 works, and keeps
# allowed panel IPv4 sources synchronized with the current panel IP.

nf_valid_ipv4() {
    local ip="$1"
    [[ "$ip" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || return 1
    local IFS='.' o1 o2 o3 o4
    read -r o1 o2 o3 o4 <<< "$ip"
    for o in "$o1" "$o2" "$o3" "$o4"; do
        (( 10#$o >= 0 && 10#$o <= 255 )) || return 1
    done
    return 0
}

nf_valid_port() {
    local port="$1"
    [[ "$port" =~ ^[0-9]+$ ]] || return 1
    (( port >= 1 && port <= 65535 )) || return 1
    return 0
}

# Pure stdin->stdout transformer for iptables-save output.
# Usage: iptables-save | nf_transform_iptables_save <panel_ip> [port]
nf_transform_iptables_save() {
    local panel_ip="$1"
    local port="${2:-2222}"
    nf_valid_ipv4 "$panel_ip" || { echo "nf_transform_iptables_save: invalid panel IP" >&2; return 1; }
    nf_valid_port "$port" || { echo "nf_transform_iptables_save: invalid port" >&2; return 1; }

    awk -v panel_ip="$panel_ip" -v port="$port" '
    BEGIN {
        in_filter = 0
        saw_input_drop_rn_api = 0
        inserted = 0
        lo_rule = "-A INPUT -i lo -p tcp -m tcp --dport " port " -m comment --comment \"rn-api-lo\" -j ACCEPT"
        panel_rule = "-A INPUT -s " panel_ip "/32 -p tcp -m tcp --dport " port " -m comment --comment \"rn-api-panel\" -j ACCEPT"
        drop_rule = "-A INPUT ! -s " panel_ip "/32 -p tcp -m tcp --dport " port " -m comment --comment \"rn-api\" -j DROP"
    }
    function is_port_match(line) {
        return (line ~ ("--dport " port "([[:space:]]|$)"))
    }
    function is_rn_api_comment(line) {
        return (line ~ /--comment ("?rn-api"?|"?rn-api-lo"?|"?rn-api-panel"?)/)
    }
    function is_lo_port_accept(line) {
        return (line ~ /^-A INPUT / && line ~ /(^|[[:space:]])-i lo([[:space:]]|$)/ && is_port_match(line) && line ~ /-j ACCEPT([[:space:]]|$)/)
    }
    function is_port_drop(line) {
        return (line ~ /^-A INPUT / && is_port_match(line) && line ~ /-j (DROP|REJECT)([[:space:]]|$)/)
    }
    function emit_managed(include_drop) {
        if (inserted) return
        print lo_rule
        print panel_rule
        if (include_drop) print drop_rule
        inserted = 1
    }
    /^\*filter$/ {
        in_filter = 1
        print
        next
    }
    /^\*/ {
        in_filter = 0
        print
        next
    }
    in_filter && /^COMMIT$/ {
        if (!inserted) {
            emit_managed(saw_input_drop_rn_api)
        }
        in_filter = 0
        print
        next
    }
    in_filter && /^-A INPUT / {
        # Strip old/duplicate managed rn-api rules for this port so output is idempotent
        if (is_port_match($0) && (is_rn_api_comment($0) || is_lo_port_accept($0))) {
            if ($0 ~ /-j (DROP|REJECT)([[:space:]]|$)/) {
                saw_input_drop_rn_api = 1
            }
            next
        }
        # Any other DROP/REJECT rule on the management port: ensure our loopback + panel ACCEPT appear BEFORE it
        if (is_port_drop($0)) {
            if (!inserted) {
                print lo_rule
                print panel_rule
                inserted = 1
            }
            print
            next
        }
    }
    { print }
    '
}

# Reconcile UFW rules for the management port (dry_run=1 prints planned commands only).
nf_reconcile_ufw() {
    local panel_ip="$1"
    local port="${2:-2222}"
    local dry_run="${3:-0}"
    nf_valid_ipv4 "$panel_ip" || return 1
    nf_valid_port "$port" || return 1
    command -v ufw >/dev/null 2>&1 || return 0

    local status_out stale_nums=()
    status_out=$(LC_ALL=C ufw status numbered 2>/dev/null || true)

    # Identify stale IPv4-specific ALLOW IN rules on <port>/tcp that are not panel_ip and not loopback
    while IFS= read -r num; do
        [ -n "$num" ] && stale_nums+=("$num")
    done < <(
        printf '%s\n' "$status_out" | awk -v panel_ip="$panel_ip" -v port="$port" '
        /^[[:space:]]*\[[[:space:]]*[0-9]+\]/ {
            line = $0
            sub(/^[[:space:]]*\[[[:space:]]*/, "", line)
            num = line
            sub(/\].*$/, "", num)
            rest = $0
            sub(/^[[:space:]]*\[[[:space:]]*[0-9]+\][[:space:]]+/, "", rest)
            # Match port/tcp ALLOW IN <specific single IPv4>
            if (rest ~ ("^" port "(/tcp)?([[:space:]]|$)") && rest ~ /ALLOW IN/) {
                if (rest ~ / on lo([[:space:]]|$)/) next
                # Extract source column after ALLOW IN
                src = rest
                sub(/^.*ALLOW IN[[:space:]]+/, "", src)
                sub(/[[:space:]]+#.*$/, "", src)
                gsub(/^[[:space:]]+|[[:space:]]+$/, "", src)
                if (src ~ /^([0-9]{1,3}\.){3}[0-9]{1,3}(\/32)?$/) {
                    bare = src
                    sub(/\/32$/, "", bare)
                    if (bare != panel_ip && bare != "127.0.0.1") {
                        print num
                    }
                }
            }
        }
        ' | sort -rn
    )

    if [ "$dry_run" = "1" ]; then
        printf 'ufw allow in on lo to any port %s proto tcp comment rn-api-lo\n' "$port"
        printf 'ufw allow from %s to any port %s proto tcp comment rn-api-panel\n' "$panel_ip" "$port"
        for num in "${stale_nums[@]}"; do
            printf 'ufw --force delete %s\n' "$num"
        done
        return 0
    fi

    ufw allow in on lo to any port "$port" proto tcp comment rn-api-lo >/dev/null 2>&1 || true
    ufw allow from "$panel_ip" to any port "$port" proto tcp comment rn-api-panel >/dev/null 2>&1 || true
    for num in "${stale_nums[@]}"; do
        ufw --force delete "$num" >/dev/null 2>&1 || true
    done
    return 0
}

# Full idempotent reconciliation for a node's management port.
nf_reconcile_node_port() {
    local panel_ip="$1"
    local port="${2:-2222}"
    nf_valid_ipv4 "$panel_ip" || return 1
    nf_valid_port "$port" || return 1

    if command -v iptables-save >/dev/null 2>&1 && command -v iptables-restore >/dev/null 2>&1; then
        local current updated
        current=$(iptables-save 2>/dev/null || true)
        if [ -n "$current" ]; then
            updated=$(printf '%s\n' "$current" | nf_transform_iptables_save "$panel_ip" "$port") || return 1
            if [ "$updated" != "$current" ]; then
                printf '%s\n' "$updated" | iptables-restore
            fi
        fi
    fi

    nf_reconcile_ufw "$panel_ip" "$port" 0
}
