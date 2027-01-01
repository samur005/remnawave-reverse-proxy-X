#!/bin/bash
# Official Remnawave images vs Remnawave X (qWDTT + branded subscription page).

REMN_EDITION_FILE="${DIR_REMNAWAVE}edition"
REMN_BACKEND_OFFICIAL="remnawave/backend:3"
REMN_NODE_OFFICIAL="remnawave/node:latest"
REMN_SUB_OFFICIAL="remnawave/subscription-page:latest"
REMN_BACKEND_X="ghcr.io/samur005/backend-x:3.4.11-x.42"
REMN_NODE_X="ghcr.io/samur005/node-x:3.4.6-x.9-v62-rc1"
REMN_SUB_X="ghcr.io/samur005/subscription-page-x:latest"

REMN_EDITION="${REMN_EDITION:-}"
REMN_BACKEND_IMAGE="${REMN_BACKEND_IMAGE:-$REMN_BACKEND_OFFICIAL}"
REMN_NODE_IMAGE="${REMN_NODE_IMAGE:-$REMN_NODE_OFFICIAL}"
REMN_SUB_IMAGE="${REMN_SUB_IMAGE:-$REMN_SUB_OFFICIAL}"


# These pins are generated only after public release archive verification.
RWX_BACKEND_ID="sha256:74218eefc048e91f0c75fb25ddcd588d158360afd3cb9c5be6fa50a9e3e56803"
RWX_BACKEND_CONFIG="sha256:d4704380574b8663d4301314745eee83f23081bce25d021aac512ffbfbf075a2"
RWX_BACKEND_SHA="af8e849298f5600b55e83ca1a4e4e6842dc1803049c92563e45d1cdfe5744f8a"
RWX_BACKEND_ARCHIVE="https://github.com/samur005/backend-X/releases/download/3.4.11-x.42/image-3.4.11-x.42-linux-amd64.tar.gz"
RWX_NODE_ID="sha256:19ac15a3e184af7f9d136f7e7c42a4494d2181d5affec83a2491cde06dde9d1b"
RWX_NODE_CONFIG="sha256:a8bab8e5d5977da26c0c79b85092a1db2520e9d75a15aa4c86b9f763911adb98"
RWX_NODE_SHA="341fbcdb66e164fa23920a18f6c451ddefc10b41e702e9c01dabfb2a942e186a"
RWX_NODE_ARCHIVE="https://github.com/samur005/node-X/releases/download/3.4.6-x.9-v62-rc1/image-3.4.6-x.9-v62-rc1-linux-amd64.tar.gz"
RWX_MAINTENANCE_COMMIT="e9d161b4d7baf9a3768334bdfe54c0fc68cf29af"

# Pinned WARP Native release artifacts (used by panel-driven ops_warp_remote.py)
RWX_WARP_UPSTREAM_VERSION="3.0"
RWX_WARP_UPSTREAM_COMMIT="0e72d8e594c6c22aecf2e0842c2730eb470e1a71"
RWX_WARP_INSTALL_SH_SHA256="afd6db07d6739d0ff5b077f2787ebc6acf1ce83dcb5ffb9023e1a01b778c56c6"
RWX_WARP_WGCF_VERSION="v2.3.1"
RWX_WARP_WGCF_AMD64_SHA256="4fb7a136aa470ece11d17949c7db07b040ec9c604742dc8680bcf1889f85d0c8"
RWX_WARP_WGCF_ARM64_SHA256="710ab2d8ac145d81a4cf0c11bdb0e05914f77ae2a45f67b87e718d84b4cb7301"
RWX_WARP_WGCF_ARMV7_SHA256="de57cf6cdc8678cb15ae1cde75dacca39959e30a3a27482a14b9828da2308f03"

rwx_load_verified_image() (
    set -euo pipefail
    umask 077
    local image="$1" id="$2" url="$3" sha="$4" config_id="${5:-$2}" work found
    [[ "$id" =~ ^sha256:[a-f0-9]{64}$ && "$config_id" =~ ^sha256:[a-f0-9]{64}$ && "$sha" =~ ^[a-f0-9]{64}$ ]] || return 1
    [[ "$url" == https://github.com/samur005/*/releases/download/* ]] || return 1
    [ "$(uname -m)" = x86_64 ] || { echo "Remnawave X release supports amd64 only" >&2; return 1; }
    found="$(docker image inspect --format '{{.Id}}' "$image" 2>/dev/null || true)"
    [ "$found" != "$id" ] && [ "$found" != "$config_id" ] || return 0
    [ -z "$found" ] || { echo "Refusing to overwrite an unexpected local image: $image" >&2; return 1; }
    work="$(mktemp -d)" || return 1
    trap 'rm -rf -- "$work"' EXIT
    curl -fL --retry 3 --connect-timeout 20 --max-time 1800 --proto '=https' --proto-redir '=https' "$url" -o "$work/image.tar.gz" || return 1
    printf '%s  %s\n' "$sha" "$work/image.tar.gz" | sha256sum -c - || return 1
    gzip -t "$work/image.tar.gz" || return 1
    docker load -i "$work/image.tar.gz" || return 1
    found="$(docker image inspect --format '{{.Id}}' "$image")" || return 1
    [ "$found" = "$id" ] || [ "$found" = "$config_id" ]
)

rwx_install_verified_maintenance() (
    set -euo pipefail
    umask 077
    [[ "$RWX_MAINTENANCE_COMMIT" =~ ^[a-f0-9]{40}$ ]] || return 1
    local work file
    work=$(mktemp -d) || return 1
    trap 'rm -rf -- "$work"' EXIT
    cat > "$work/SHA256SUMS" <<'RWX_MANIFEST'
03b4002618288cd21810a055923f1375e7816048f94c1faa9d49781db7cfe7a9  ops-install.sh
19684ffe233ee83c38fa7364a23b59093cf40a99cc7eb5ce87231c2501f2b05e  ops_daemon.py
5ea9db6af4af13a347ceb5c9f093f5743d7867d8af079b45e767e257cad0c629  ops_components.py
0d464a83ebea79a2127b9b89867bac6e733b2bae3c254342a26e1eed83f93464  ops_backup_checker.py
ef3950ce2089a0e37a820076c3304b9d655bb2c1620d93ba2a1d4c6b28d1577e  ops_netbird.py
14ae771c7d8ed55a951062cab98b1a6a92f9d170270b74188a4b14229a612de1  ops_bridge.py
115c01103501a9a60b03c2cbc661901c972904bba751e10d30b4c5a9ca4ff491  ops_reverse_cascade.py
01e007f2d4185e058f7b02682ec796ce8b784d1a84a271b3dd7f43dbfba7e2f8  ops_ssh_enrollment.py
3f9ec47bc5ffe2528c9c584161aa7e658fe2f772a837144a5da8818885f04e7d  ops_node_install.py
7639e10ca2ebba313f6e111fe6da633f8ebebc5f4060bbd0bca49869fac5ac25  ops_warp.py
feddd19d77177ee97fc66a2b06901a09abe8461d7158c2d04bd3545156050017  ops_warp_remote.py
0bbacd96f75f0691316eef666b4125b47bdd260c08ed2338e185965fc7d3b7ce  ops_cdn4g.py
34d2e0372abc9c4e64572c617d967ab19eaa8bfe700520e7663b8fbc9af7ff8d  ops_inbound_template.py
5c2d212066b611fb430b1a4641e593b03d2443d451e48e2244ab9d6992d86e6a  ops_subscription_rules.py
aaddb98d034753cd59631680b9dcd8def5f6cc70b7c086a304f7f7320e8ec9ea  ops_subscription_presets.py
d65713efe85e135ca8e0a314aa70e0e4bef162451e6ab6eb046d9bfdd44adf8f  ops_subscription_page.py
d8eb317ece99ade8f47c5c1be00ac031798f7294eafadad357d4dcf62c04e71e  ops_subscription_themes.py
72ba86b102bb7925ef8210aceb332bcce8ec2e516d748eb84d5577b22d4bf848  ops_telegram_backup.py
791baa09f329df640e3633900cfa612a7bd36cf76054f94418480493a3521c45  ops_backup_restore.py
fad659eabe966d362b1c3fe9998a5f06f4a2f272d2a4444f0e2541c5ea799587  ops_restore_live.py
57b57637d8381c3b5c3c7a6cbb9d2a400acc1b281f9e3816c169836317000637  ops_restore_entry.py
238c0ebf4feea5e487c35001f587b3b8436595e4297e626f3ffe7136297b177e  ops_restore_ingress.py
b34a372350b178adff734c9bbbf5635c9bf5632beeb19326123ede4c40def195  ops_restore_postgres.py
6785ef9047a62a00686b063326494605aea732c60f3d7e6529aa3fb77d7d1d66  ops_restore_cache.py
457debbd4d5b4e74fba4c9adf4daf07e0a6af1861c6d874488c7202c0261555e  ops_restore_coordinator.py
bd1352d4e75ec5ac60dab62b700a1e5a1883feb3664610b4c0da63d2705ea202  ops_restore_transaction.py
cc9a9753b5005b09836be3d0f3af92c15f02cc8e03b73c4da7daec464d8f72ac  ops_restore_cache_snapshot.py
1fc508e917a96de30819f6aa3433181ec6bfd4db5feff29870a1232c81aea73c  ops_restore_stock_adapter.py
5543ba471b438d1f46f00d1ff6392cd192327c841d144a0df3c4e12d96b271e1  ops_restore_cache_migration_plan.py
7cefb47944fdec7067b50d897b41fdfd666db4c0d8bbf942741d01dcadf36c2b  ops_restore_seed_guard.py
131f5884e490394fa12c8048278874299075c139ef9289cc823f6f40d06f3029  ops_orion_index.html
ae21e036da89bd8f4a20c65c9e9623e759ca15eecd1717add86f0d6673b316fb  remnawave-maintenance.service
909aac7f6d30798f806ed630aa8f0ebe25016e81f7c51cf4dce958c704b6569e  ops_direct_cascade.py
c12af67d543130f28cbfbfec669807cb460fabcfb3340375dfc86c4a3e3cedc4  ops_management_tunnel.py
085af36d642d21002e764461068774a3d19e659b8911cdfdd48c0f8e3cebd479  ops_netbird_setup.py
13439b0652d02c8bf396998cea830807a7f897f62ef353e54b62fd5f21404ffa  ops_netbird_fixed_runtime.py
95dac963b2cd8f75e19edfe86a532fa37384e8594fc53e9df14a669980a58c0c  ops_certificates.py
RWX_MANIFEST
    # Reinstall preflight and actual installation can invoke this twice.
    # Reuse only a byte-exact installed service plus healthy local socket.
    local all_match=1 installed mode
    [ "$(stat -c '%u:%a' /opt/remnawave-maintenance 2>/dev/null || true)" = "0:700" ] || all_match=0
    while read -r sha file; do
        case "$file" in
            ops-install.sh) continue ;;
            remnawave-maintenance.service) installed="/etc/systemd/system/$file"; mode="0:644" ;;
            *) installed="/opt/remnawave-maintenance/$file"; mode="0:600" ;;
        esac
        [ -f "$installed" ] && [ ! -L "$installed" ] &&
            [ "$(stat -c '%u:%a' "$installed")" = "$mode" ] &&
            printf '%s  %s\n' "$sha" "$installed" | sha256sum -c - >/dev/null 2>&1 || all_match=0
    done < "$work/SHA256SUMS"
    if [ "$all_match" = 1 ] && systemctl is-active --quiet remnawave-maintenance.service &&
        curl -fsS --max-time 2 --unix-socket /run/remnawave-maintenance/ops.sock http://localhost/health >/dev/null; then
        return 0
    fi
    # First fetch the immutable commit archive; extract only individually
    # whitelisted paths to our private directory. No archive paths are created.
    # Per-file hashes, not the transport/mirror, are the trust boundary.
    local archive_ok=0 mirror_url got prefix
    prefix="remnawave-reverse-proxy-X-$RWX_MAINTENANCE_COMMIT/src/modules"
    if curl -fLsS --retry 2 --connect-timeout 10 --max-time 120 \
        --proto '=https' --proto-redir '=https' \
        "https://codeload.github.com/samur005/remnawave-reverse-proxy-X/tar.gz/$RWX_MAINTENANCE_COMMIT" \
        -o "$work/source.tar.gz"; then
        archive_ok=1
    fi
    while read -r sha file; do
        [[ "$file" =~ ^[A-Za-z0-9_.-]+$ ]] || return 1
        if [ "$archive_ok" = 1 ] &&
            tar -xOzf "$work/source.tar.gz" "$prefix/$file" > "$work/$file" &&
            printf '%s  %s\n' "$sha" "$work/$file" | sha256sum -c - >/dev/null 2>&1; then
            continue
        fi
        got=0
        for mirror_url in \
            "https://raw.githubusercontent.com/samur005/remnawave-reverse-proxy-X/$RWX_MAINTENANCE_COMMIT/src/modules/$file" \
            "https://github.com/samur005/remnawave-reverse-proxy-X/raw/$RWX_MAINTENANCE_COMMIT/src/modules/$file" \
            "https://cdn.jsdelivr.net/gh/samur005/remnawave-reverse-proxy-X@$RWX_MAINTENANCE_COMMIT/src/modules/$file"; do
            if curl -fLsS --retry 2 --connect-timeout 10 --max-time 120 \
                --proto '=https' --proto-redir '=https' "$mirror_url" -o "$work/$file" &&
                printf '%s  %s\n' "$sha" "$work/$file" | sha256sum -c - >/dev/null 2>&1; then
                got=1
                break
            fi
        done
        [ "$got" = 1 ] || { echo "Unable to verify pinned maintenance file: $file" >&2; return 1; }
    done < "$work/SHA256SUMS"
    bash "$work/ops-install.sh" --install
)

# Secure generated files explicitly: backup guard refuses writable config
# and secrets must not depend on host shell umask. Official edition unchanged.
rwx_prepare_install_directory() {
    local dir="$1"
    if [ "$REMN_EDITION" = "custom" ]; then
        [ ! -L "$dir" ] || return 1
        install -d -m 700 -- "$dir" || return 1
        [ "$(stat -c '%u:%a' -- "$dir")" = "$(id -u):700" ] || return 1
    else
        mkdir -p -- "$dir" || return 1
    fi
}
rwx_prepare_generated_config() {
    local file="$1"
    [ "$REMN_EDITION" = "custom" ] || return 0
    [ ! -L "$file" ] && [ ! -d "$file" ] || return 1
    install -m 600 -- /dev/null "$file" || return 1
    [ "$(stat -c '%u:%a' -- "$file")" = "$(id -u):600" ]
}

prepare_remn_panel_assets() {
    RWX_MAINTENANCE_MOUNT="" # exact full frontend is inside image
    RWX_BACKEND_PULL_LINE=""
    RWX_CACHE_MOUNT=""
    RWX_CACHE_VOLUME=""
    [ "$REMN_EDITION" = "custom" ] || return 0
    rwx_load_verified_image "$REMN_BACKEND_X" "$RWX_BACKEND_ID" "$RWX_BACKEND_ARCHIVE" "$RWX_BACKEND_SHA" "$RWX_BACKEND_CONFIG" || return 1
    rwx_install_verified_maintenance || return 1
    REMN_BACKEND_IMAGE="$REMN_BACKEND_X"
    RWX_BACKEND_PULL_LINE="pull_policy: never # rwx-pinned-release"
    RWX_MAINTENANCE_MOUNT=$'      - /run/remnawave-maintenance:/run/remnawave-maintenance:ro # rwx-maintenance\n      - /var/lib/remnawave-maintenance/restore-seed:/run/remnawave-restore-seed:ro # rwx-maintenance'
    RWX_CACHE_MOUNT="      - rwx-cache-data:/data"
    RWX_CACHE_VOLUME=$'  rwx-cache-data:\n    name: remnawave-cache-data-rwx\n    driver: local\n    external: false'
}

prepare_remn_node_image() {
    RWX_NODE_PULL_LINE=""
    [ "$REMN_EDITION" = "custom" ] || return 0
    rwx_load_verified_image "$REMN_NODE_X" "$RWX_NODE_ID" "$RWX_NODE_ARCHIVE" "$RWX_NODE_SHA" "$RWX_NODE_CONFIG" || return 1
    REMN_NODE_IMAGE="$REMN_NODE_X"
    RWX_NODE_PULL_LINE="pull_policy: never # rwx-pinned-release"
}

set_remn_edition_images() {
    local edition="${1:-official}"
    REMN_EDITION="$edition"
    if [ "$edition" = "custom" ]; then
        REMN_BACKEND_IMAGE="$REMN_BACKEND_X"
        REMN_NODE_IMAGE="$REMN_NODE_X"
        REMN_SUB_IMAGE="$REMN_SUB_X"
    else
        REMN_BACKEND_IMAGE="$REMN_BACKEND_OFFICIAL"
        REMN_NODE_IMAGE="$REMN_NODE_OFFICIAL"
        REMN_SUB_IMAGE="$REMN_SUB_OFFICIAL"
        REMN_EDITION="official"
    fi
}

detect_remn_edition() {
    local file
    for file in /opt/remnawave/docker-compose.yml /opt/remnanode/docker-compose.yml; do
        [ -f "$file" ] || continue
        if grep -qE 'image:[[:space:]]*ghcr.io/samur005/(backend-x|node-x|subscription-page-x)' "$file"; then
            echo custom
            return 0
        fi
        if grep -qE 'image:[[:space:]]*remnawave/(backend|node):' "$file"; then
            echo official
            return 0
        fi
    done
    return 1
}

load_remn_edition() {
    local edition=""
    if [ -f "$REMN_EDITION_FILE" ]; then
        edition=$(tr -d '[:space:]' < "$REMN_EDITION_FILE")
    fi
    if [ -z "$edition" ]; then
        edition=$(detect_remn_edition || true)
    fi
    [ -n "$edition" ] || edition="official"
    set_remn_edition_images "$edition"
}

save_remn_edition() {
    local edition="${1:-official}"
    mkdir -p "$(dirname "$REMN_EDITION_FILE")"
    printf '%s\n' "$edition" > "$REMN_EDITION_FILE"
    set_remn_edition_images "$edition"
}

# Ask Official vs Remnawave-X once, unless an edition is already saved or detected.
prompt_remn_edition() {
    local force="${1:-}"
    local choice=""
    load_remn_edition
    if [ "$force" != "force" ] && [ -f "$REMN_EDITION_FILE" ]; then
        return 0
    fi
    if [ "$force" != "force" ] && detect_remn_edition >/dev/null; then
        save_remn_edition "$(detect_remn_edition)"
        return 0
    fi

    echo -e ""
    echo -e "${COLOR_GREEN}${LANG[EDITION_TITLE]}${COLOR_RESET}"
    echo -e "${COLOR_YELLOW}${LANG[EDITION_HINT]}${COLOR_RESET}"
    echo -e "${COLOR_YELLOW}1. ${LANG[EDITION_OFFICIAL]}${COLOR_RESET}"
    echo -e "${COLOR_YELLOW}2. ${LANG[EDITION_CUSTOM]}${COLOR_RESET}"
    reading "${LANG[EDITION_PROMPT]}" choice
    case "$choice" in
        2)
            save_remn_edition custom
            echo -e "${COLOR_GREEN}${LANG[EDITION_CUSTOM_SAVED]}${COLOR_RESET}"
            ;;
        *)
            save_remn_edition official
            echo -e "${COLOR_GREEN}${LANG[EDITION_OFFICIAL_SAVED]}${COLOR_RESET}"
            ;;
    esac
}

# Rewrite backend/node/subscription-page image lines to the saved edition.
rewrite_compose_images() {
    local file="$1"
    [ -f "$file" ] || return 0
    load_remn_edition
    local tmp backend_x="$REMN_BACKEND_X"
    tmp=$(mktemp) || return 1
    if [ "$REMN_EDITION" = "custom" ]; then
        if grep -qE 'image:[[:space:]]*(ghcr.io/samur005/backend-x:|remnawave/backend:)' "$file"; then
            # Existing cache/restore volumes need migration before enabling the
            # new host operations. Never silently replace a volatile cache.
            grep -Fq '/run/remnawave-maintenance:/run/remnawave-maintenance:ro' "$file" &&
                grep -Fq '/run/remnawave-restore-seed:ro' "$file" &&
                grep -qE '^[[:space:]]+- [^:]+:/data(:rw)?[[:space:]]*$' "$file" || {
                echo "Existing panel needs the verified maintenance/cache migration before update." >&2
                rm -f -- "$tmp"; return 1;
            }
            if grep -F '/opt/app/frontend' "$file" | grep -vE '^[[:space:]]+- /opt/remnawave-x-ui/[a-f0-9]{64}:/opt/app/frontend:ro # rwx-subscription-palette$' | grep -q .; then
                echo 'Existing custom frontend mount needs manual review' >&2; rm -f -- "$tmp"; return 1
            fi
            prepare_remn_panel_assets || { rm -f -- "$tmp"; return 1; }
        fi
        if grep -qE 'image:[[:space:]]*(ghcr.io/samur005/node-x:|remnawave/node:)' "$file"; then
            prepare_remn_node_image || { rm -f -- "$tmp"; return 1; }
        fi
        sed -E \
            -e '\|^[[:space:]]+- /opt/remnawave-x-ui/[a-f0-9]{64}:/opt/app/frontend:ro # rwx-subscription-palette$|d' \
            -e 's|(image:[[:space:]]*)remnawave/backend:[^[:space:]]+|\1'"$backend_x"'|' \
            -e 's|(image:[[:space:]]*)ghcr.io/samur005/backend-x:[^[:space:]]+|\1'"$backend_x"'|' \
            -e 's|(image:[[:space:]]*)remnawave/node:[^[:space:]]+|\1'"$REMN_NODE_X"'|' \
            -e 's|(image:[[:space:]]*)ghcr.io/samur005/node-x:[^[:space:]]+|\1'"$REMN_NODE_X"'|' \
            -e 's|(image:[[:space:]]*)remnawave/subscription-page:[^[:space:]]+|\1'"$REMN_SUB_X"'|' \
            -e 's|(image:[[:space:]]*)ghcr.io/samur005/subscription-page-x:[^[:space:]]+|\1'"$REMN_SUB_X"'|' \
            "$file" > "$tmp" || { rm -f -- "$tmp"; return 1; }
    else
        sed -E \
            -e '\|^[[:space:]]+- /opt/remnawave-x-ui/[a-f0-9]{64}:/opt/app/frontend:ro # rwx-subscription-palette$|d' \
            -e 's|(image:[[:space:]]*)ghcr.io/samur005/backend-x:[^[:space:]]+|\1'"$REMN_BACKEND_OFFICIAL"'|' \
            -e 's|(image:[[:space:]]*)remnawave/backend:[^[:space:]]+|\1'"$REMN_BACKEND_OFFICIAL"'|' \
            -e 's|(image:[[:space:]]*)ghcr.io/samur005/node-x:[^[:space:]]+|\1'"$REMN_NODE_OFFICIAL"'|' \
            -e 's|(image:[[:space:]]*)remnawave/node:[^[:space:]]+|\1'"$REMN_NODE_OFFICIAL"'|' \
            -e 's|(image:[[:space:]]*)ghcr.io/samur005/subscription-page-x:[^[:space:]]+|\1'"$REMN_SUB_OFFICIAL"'|' \
            -e 's|(image:[[:space:]]*)remnawave/subscription-page:[^[:space:]]+|\1'"$REMN_SUB_OFFICIAL"'|' \
            "$file" > "$tmp" || { rm -f -- "$tmp"; return 1; }
    fi
    if [ "$REMN_EDITION" = "custom" ]; then
        local patched
        patched=$(mktemp) || { rm -f -- "$tmp"; return 1; }
        python3 - "$tmp" "$patched" <<'RWX_PULL_POLICY'
import re,sys
src,dst=sys.argv[1:]
lines=open(src).read().splitlines(True)
lines=[line for line in lines if not re.fullmatch(r'\s*pull_policy: never # rwx-pinned-release\s*',line)]
for i,line in reversed(list(enumerate(lines))):
    m=re.match(r'( +)image:\s*ghcr\.io/samur005/(?:backend-x|node-x):',line)
    if not m: continue
    indent=len(m.group(1))
    start=i-1
    while start>=0 and (not lines[start].strip() or len(lines[start])-len(lines[start].lstrip())>=indent): start-=1
    end=i+1
    while end<len(lines) and (not lines[end].strip() or len(lines[end])-len(lines[end].lstrip())>=indent): end+=1
    if any(re.match(r' +'+'pull_policy:',x) for x in lines[start+1:end]):
        raise SystemExit('Existing custom pull_policy must be reviewed before update')
    lines.insert(i+1,m.group(1)+'pull_policy: never # rwx-pinned-release\n')
open(dst,'w').writelines(lines)
RWX_PULL_POLICY
        if [ "$?" -ne 0 ]; then rm -f -- "$tmp" "$patched"; return 1; fi
        mv -- "$patched" "$tmp" || { rm -f -- "$tmp" "$patched"; return 1; }
    else
        sed -i -e '/^[[:space:]]*pull_policy: never # rwx-pinned-release$/d' \
            -e '\|^[[:space:]]*- /run/remnawave-maintenance:/run/remnawave-maintenance:ro # rwx-maintenance$|d' \
            -e '\|^[[:space:]]*- /var/lib/remnawave-maintenance/restore-seed:/run/remnawave-restore-seed:ro # rwx-maintenance$|d' "$tmp" || { rm -f -- "$tmp"; return 1; }
    fi
    if cmp -s "$tmp" "$file"; then
        rm -f -- "$tmp"
        return 0
    fi
    chmod --reference="$file" "$tmp" || { rm -f -- "$tmp"; return 1; }
    mv "$tmp" "$file"
}

# Retire only the exact override generated by the first activation hotfix.
rwx_retire_local_provision_override() {
    local dir="$1" backup_dir="$2" file="$1/docker-compose.override.yml"
    [ "$REMN_EDITION" = "custom" ] || return 0
    [ -f "$file" ] && [ ! -L "$file" ] || return 0
    grep -qE '^[[:space:]]*image:[[:space:]]*ghcr.io/samur005/backend-x:' "$dir/docker-compose.yml" || return 0
    cmp -s "$file" <(printf 'services:\n remnawave:\n image: rwx-local:provision-fast-20261218\n pull_policy: never\n') || return 0
    mv -- "$file" "$backup_dir/rwx-local-provision.override.yml"
}

restore_update_compose() {
    local dir="$1" backup_dir="$2" saved="$2/rwx-local-provision.override.yml"
    [ ! -f "$backup_dir/docker-compose.yml" ] || cp -a "$backup_dir/docker-compose.yml" "$dir/" || return 1
    [ -f "$saved" ] || return 0
    # A user-created override appearing after the update must not be overwritten.
    [ ! -e "$dir/docker-compose.override.yml" ] && [ ! -L "$dir/docker-compose.override.yml" ] ||
        cmp -s "$saved" "$dir/docker-compose.override.yml" || return 1
    [ -e "$dir/docker-compose.override.yml" ] || cp -a -- "$saved" "$dir/docker-compose.override.yml"
}

backup_stack_dir() {
    local dir="$1"
    local ts backup_dir
    ts=$(date +%Y%m%d-%H%M%S)
    backup_dir="$dir/backup/update-$ts"
    if ! (umask 077 && mkdir -p "$backup_dir") || ! chmod 700 "$backup_dir"; then
        return 1
    fi
    [ -f "$dir/docker-compose.yml" ] && cp -a "$dir/docker-compose.yml" "$backup_dir/"
    [ -f "$dir/.env" ] && cp -a "$dir/.env" "$backup_dir/"
    [ -f "$dir/nginx.conf" ] && cp -a "$dir/nginx.conf" "$backup_dir/"
    [ -f "$dir/Caddyfile" ] && cp -a "$dir/Caddyfile" "$backup_dir/"
    (cd "$dir" && docker compose images > "$backup_dir/images-before.txt" 2>&1) || true
    printf '%s\n' "$backup_dir"
}

rollback_stack_dir() {
    local dir="$1"
    local backup_dir="$2"
    [ -d "$backup_dir" ] || return 1
    echo -e "${COLOR_YELLOW}${LANG[ROLLBACK_START]} ($dir)${COLOR_RESET}"
    cd "$dir" || return 1
    docker compose down > "$backup_dir/rollback-down.log" 2>&1 || true
    restore_update_compose "$dir" "$backup_dir" || return 1
    [ -f "$backup_dir/.env" ] && cp -a "$backup_dir/.env" "$dir/"
    [ -f "$backup_dir/nginx.conf" ] && cp -a "$backup_dir/nginx.conf" "$dir/"
    [ -f "$backup_dir/Caddyfile" ] && cp -a "$backup_dir/Caddyfile" "$dir/"
    if docker compose up -d > "$backup_dir/rollback-up.log" 2>&1; then
        printf "${COLOR_GREEN}${LANG[ROLLBACK_DONE]}${COLOR_RESET}\n" "$backup_dir"
        return 0
    fi
    printf "${COLOR_RED}${LANG[ROLLBACK_FAILED]}${COLOR_RESET}\n" "$backup_dir"
    tail -n 20 "$backup_dir/rollback-up.log"
    return 1
}

latest_update_backup() {
    local dir="$1"
    ls -1dt "$dir"/backup/update-* 2>/dev/null | head -n 1
}
