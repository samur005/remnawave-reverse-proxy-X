#!/bin/bash
# Official Remnawave images vs Remnawave X (qWDTT + branded subscription page).

REMN_EDITION_FILE="${DIR_REMNAWAVE}edition"
REMN_BACKEND_OFFICIAL="remnawave/backend:3"
REMN_NODE_OFFICIAL="remnawave/node:latest"
REMN_SUB_OFFICIAL="remnawave/subscription-page:latest"
REMN_BACKEND_X="ghcr.io/samur005/backend-x:3.4.11-x.36@sha256:66b178216f9bc97de05b2ce55d20bc80031da703bdee022090cc25dfcfb786d6"
REMN_NODE_X="ghcr.io/samur005/node-x:latest"
REMN_SUB_X="ghcr.io/samur005/subscription-page-x:latest"

REMN_EDITION="${REMN_EDITION:-}"
REMN_BACKEND_IMAGE="${REMN_BACKEND_IMAGE:-$REMN_BACKEND_OFFICIAL}"
REMN_NODE_IMAGE="${REMN_NODE_IMAGE:-$REMN_NODE_OFFICIAL}"
REMN_SUB_IMAGE="${REMN_SUB_IMAGE:-$REMN_SUB_OFFICIAL}"

# The UI was built and verified against this exact multi-platform backend.
RWX_PALETTE_BASE="$REMN_BACKEND_X"
RWX_PALETTE_ARCHIVE="https://raw.githubusercontent.com/samur005/frontend-X/c144af3b00e74e43c3ef7229a7763036e4f43fc6/palette-frontend.tar.gz"
RWX_PALETTE_SHA256="aeea8bd5e6a56882a027d224c66e6159686303726ac5f13aca4a2489a706fed8"
RWX_MENU_ARCHIVE="https://raw.githubusercontent.com/samur005/frontend-X/f53e4b622e3fd239caa14aafabdb00b1088c96cf/menu-overlay.tar.gz"
RWX_MENU_SHA256="a3f5c1a38d9e5b815538ba4fbb7cd6a9d2ff4dd234eaa0c76d6b89020f633c8d"
RWX_PALETTE_ENTRY="index-DPx8X4RT.js"
RWX_PALETTE_ROOT="/opt/remnawave-x-ui"

rwx_stage_palette() (
    local target="$1" work cid=""
    if [ -f "$target/.rwx-palette-ready" ] && [ -s "$target/index.html" ] &&
        [ -s "$target/assets/${RWX_PALETTE_ENTRY}" ]; then
        return 0
    fi
    mkdir -p "$RWX_PALETTE_ROOT" || return 1
    work=$(mktemp -d "$RWX_PALETTE_ROOT/.palette.XXXXXXXX") || return 1
    trap 'if [ -n "$cid" ]; then docker rm -v "$cid" >/dev/null 2>&1 || true; fi; rm -rf -- "$work"' EXIT
    curl -fLsS ${CURL_IP_FLAGS:-} --retry 2 --connect-timeout 10 --max-time 120 \
        "$RWX_PALETTE_ARCHIVE" -o "$work/ui.tar.gz" || return 1
    printf '%s  %s\n' "$RWX_PALETTE_SHA256" "$work/ui.tar.gz" | sha256sum -c - >/dev/null || return 1
    mkdir "$work/frontend" || return 1
    curl -fLsS ${CURL_IP_FLAGS:-} --retry 2 --connect-timeout 10 --max-time 120 \
        "$RWX_MENU_ARCHIVE" -o "$work/menu.tar.gz" || return 1
    printf '%s  %s\n' "$RWX_MENU_SHA256" "$work/menu.tar.gz" | sha256sum -c - >/dev/null || return 1
    # Copy the validator and static files from a never-started container.
    cid=$(docker create "$RWX_PALETTE_BASE") || return 1
    docker cp "$cid:/opt/app/frontend/." "$work/frontend/" || return 1
    tar -xzf "$work/ui.tar.gz" --no-same-owner -C "$work/frontend" || return 1
    tar -xzf "$work/menu.tar.gz" --no-same-owner -C "$work/frontend" || return 1
    local asset
    for asset in ${RWX_PALETTE_ENTRY} wasm_exec.js xray.schema.json xray.schema.cn.json singbox.schema.json mihomo.schema.json main.wasm; do
        [ -s "$work/frontend/assets/$asset" ] || return 1
    done
    grep -Fq "assets/$RWX_PALETTE_ENTRY" "$work/frontend/index.html" || return 1
    touch "$work/frontend/.rwx-palette-ready" || return 1
    mv -T -- "$work/frontend" "$target"
)

prepare_remn_panel_assets() {
    RWX_PALETTE_MOUNT=""
    [ "$REMN_EDITION" = "custom" ] || return 0
    local target="$RWX_PALETTE_ROOT/$RWX_MENU_SHA256"
    if ! { docker image inspect "$REMN_BACKEND_X" >/dev/null 2>&1 || docker pull "$REMN_BACKEND_X" >&2; } ||
        ! rwx_stage_palette "$target"; then
        printf '%s\n' "${LANG[PANEL_PALETTE_STAGE_FAILED]}" >&2
        return 1
    fi
    REMN_BACKEND_IMAGE="$RWX_PALETTE_BASE"
    RWX_PALETTE_MOUNT="      - $target:/opt/app/frontend:ro # rwx-subscription-palette"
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
        if grep -qE '^[[:space:]]+- /opt/remnawave-x-ui/[a-f0-9]{64}:/opt/app/frontend:ro # rwx-subscription-palette$' "$file"; then
            backend_x="$RWX_PALETTE_BASE"
        fi
        sed -E \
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

can_restore_update_compose() {
    local dir="$1" backup_dir="$2" file="$1/docker-compose.override.yml"
    local saved="$backup_dir/rwx-local-provision.override.yml"
    [ -f "$saved" ] || return 0
    # A user-created override appearing after the update must not be overwritten.
    if [ -e "$file" ] || [ -L "$file" ]; then
        [ -f "$file" ] && cmp -s -- "$saved" "$file"
    fi
}

restore_update_compose() {
    local dir="$1" backup_dir="$2" saved="$2/rwx-local-provision.override.yml"
    can_restore_update_compose "$dir" "$backup_dir" || return 1
    [ ! -f "$backup_dir/docker-compose.yml" ] || cp -a "$backup_dir/docker-compose.yml" "$dir/" || return 1
    [ -f "$saved" ] || return 0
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
    if ! can_restore_update_compose "$dir" "$backup_dir"; then
        printf '%s%s%s\n' "$COLOR_RED" "${LANG[ROLLBACK_OVERRIDE_CONFLICT]}" "$COLOR_RESET" >&2
        return 1
    fi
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
