#!/bin/bash
# Test UI staging and all installer paths without mutating a real Docker host.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
DIR_REMNAWAVE="$tmp/"
unset LANG
declare -A LANG=([PANEL_PALETTE_STAGE_FAILED]=blocked)
source "$ROOT/src/modules/edition.sh"
RWX_PALETTE_ROOT="$tmp/ui"

mkdir -p "$tmp/archive/assets"
echo 'old index' >"$tmp/archive/index.html"
tar -czf "$tmp/frontend.tar.gz" -C "$tmp/archive" .
echo '<script src="/assets/index-DPx8X4RT.js"></script>' >"$tmp/archive/index.html"
echo 'fixture' >"$tmp/archive/assets/index-DPx8X4RT.js"
tar -czf "$tmp/menu.tar.gz" -C "$tmp/archive" .
RWX_PALETTE_SHA256="$(sha256sum "$tmp/frontend.tar.gz" | cut -d' ' -f1)"
RWX_MENU_SHA256="$(sha256sum "$tmp/menu.tar.gz" | cut -d' ' -f1)"
curl() {
    case "${@: -3:1}" in
        "$RWX_PALETTE_ARCHIVE") cp "$tmp/frontend.tar.gz" "${!#}" ;;
        "$RWX_MENU_ARCHIVE") cp "$tmp/menu.tar.gz" "${!#}" ;;
        *) return 1 ;;
    esac
}
docker() {
    case "$1" in
        image) [[ "$2" == inspect && "$3" == "$REMN_BACKEND_X" ]] ;;
        create) [[ "$2" == "$RWX_PALETTE_BASE" ]] || return 1; echo fixture-container ;;
        cp)
            mkdir -p "$3/assets"
            local f
            for f in wasm_exec.js xray.schema.json xray.schema.cn.json singbox.schema.json mihomo.schema.json main.wasm; do
                echo legacy >"$3/assets/$f"
            done
            ;;
        rm) echo "$*" >>"$tmp/docker-cleanup.log" ;;
        *) echo "Unexpected command: docker $*" >&2; return 1 ;;
    esac
}

save_remn_edition official
prepare_remn_panel_assets
test -z "$RWX_PALETTE_MOUNT"
test ! -e "$RWX_PALETTE_ROOT"

save_remn_edition custom
test "$REMN_BACKEND_IMAGE" = 'ghcr.io/samur005/backend-x:3.4.11-x.36@sha256:66b178216f9bc97de05b2ce55d20bc80031da703bdee022090cc25dfcfb786d6'
good_sha="$RWX_MENU_SHA256"
RWX_MENU_SHA256="$(printf '%064d' 0)"
if prepare_remn_panel_assets 2>/dev/null; then
    echo 'A bad SHA-256 must block staging' >&2
    exit 1
fi
test -z "$RWX_PALETTE_MOUNT"
test ! -e "$RWX_PALETTE_ROOT/$RWX_MENU_SHA256"
RWX_MENU_SHA256="$good_sha"
prepare_remn_panel_assets
test "$REMN_BACKEND_IMAGE" = "$RWX_PALETTE_BASE"
grep -Fxq 'rm -v fixture-container' "$tmp/docker-cleanup.log"
grep -Fq 'assets/index-DPx8X4RT.js' "$RWX_PALETTE_ROOT/$good_sha/index.html"
grep -Fxq legacy "$RWX_PALETTE_ROOT/$good_sha/assets/main.wasm"
curl() { return 1; }
prepare_remn_panel_assets # verified cache survives a second invocation during reinstall

RWX_PALETTE_ROOT=/opt/remnawave-x-ui # test exact managed mount matching, no filesystem access
cat >"$tmp/docker-compose.yml" <<YAML
services:
  remnawave:
    image: ghcr.io/samur005/backend-x:3
    volumes:
      - $RWX_PALETTE_ROOT/$good_sha:/opt/app/frontend:ro # rwx-subscription-palette
      - valkey-socket:/var/run/valkey
  remnanode:
    image: ghcr.io/samur005/node-x:latest
YAML
rewrite_compose_images "$tmp/docker-compose.yml"
grep -Fxq "    image: $RWX_PALETTE_BASE" "$tmp/docker-compose.yml"
grep -Fxq "    image: ghcr.io/samur005/node-x:latest" "$tmp/docker-compose.yml"
save_remn_edition official
rewrite_compose_images "$tmp/docker-compose.yml"
grep -Fxq '    image: remnawave/backend:3' "$tmp/docker-compose.yml"
grep -Fxq '      - valkey-socket:/var/run/valkey' "$tmp/docker-compose.yml"
if grep -q 'rwx-subscription-palette' "$tmp/docker-compose.yml"; then exit 1; fi

for webserver in nginx caddy; do
  for variant in install_panel install_panel_node; do
    f="$ROOT/src/$webserver/$variant.sh"
    grep -Fxq '    prepare_remn_panel_assets || return 1' "$f"
    grep -Fxq '    image: ${REMN_BACKEND_IMAGE}' "$f"
    grep -Fxq '${RWX_PALETTE_MOUNT}' "$f"
  done
done
# Exercise the real reinstall handler when staging fails: no destructive call.
eval "$(sed -n '/^choose_reinstall_type() {$/,/^}$/p' "$ROOT/install_remnawave.sh")"
show_reinstall_options() { :; }
reading() { printf -v "$2" '%s' 4; }
read_yn() { printf -v "$1" y; }
load_edition_module() { :; }
prompt_remn_edition() { :; }
prepare_remn_panel_assets() { return 1; }
reinstall_remnawave() { touch "$tmp/unexpected-wipe"; }
COLOR_RED= COLOR_RESET=
LANG[REINSTALL_PROMPT]="" LANG[REINSTALL_WARNING]=""
if choose_reinstall_type >/dev/null; then exit 1; fi
test ! -e "$tmp/unexpected-wipe"
echo 'PASS: checksum, retained validator, all four install paths, Official, and failed-reinstall safety.'
