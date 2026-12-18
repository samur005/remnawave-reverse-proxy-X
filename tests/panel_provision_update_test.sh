#!/usr/bin/env bash
# Run the real updater with a temporary Compose project and no Docker daemon.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
export DIR_REMNAWAVE="$tmp/"
unset LANG
declare -A LANG=()
for key in UPDATING UPDATE_BACKUP UPDATE_REWRITING UPDATE_BACKUP_FAILED UPDATE_CONFIG_FAILED UPDATE_CONFIG_RESTORE_FAILED UPDATE_CUSTOM_OVERRIDE_BLOCKS WAITING IMAGES_DETECTED UPDATE_SUCCESS1 COMPOSE_PULL_FAIL NO_UPDATE DIR_NOT_FOUND ROLLBACK_START ROLLBACK_DONE ROLLBACK_FAILED ROLLBACK_OVERRIDE_CONFLICT; do
    LANG[$key]="$key"
done
COLOR_GREEN= COLOR_YELLOW= COLOR_RED= COLOR_RESET=
source "$root/src/modules/edition.sh"
source "$root/src/modules/manage_panel.sh"
mkdir "$tmp/bin"
export PATH="$tmp/bin:$PATH"
cat > "$tmp/bin/docker" <<'DOCKER'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"$TRACE"
case "$*" in
    'compose config --images')
        [ ! -f docker-compose.override.yml ] || { awk '/image:/{print $2}' docker-compose.override.yml; exit; }
        awk '/image:/{print $2}' docker-compose.yml ;;
    'compose pull') exit "${PULL_RC:-0}" ;;
    'images -q '*) echo already-cached ;;
    *) exit 0 ;;
esac
DOCKER
chmod +x "$tmp/bin/docker"
managed_compose_dirs() { echo "$stack"; }
compose_run_spinner() { shift; "$@"; }
spinner() { wait "$1"; }
sleep() { :; }
save_remn_edition custom

old=ghcr.io/samur005/backend-x:3
for scenario in plain cached-override pull-failure user-override; do
    stack="$tmp/$scenario"
    mkdir "$stack"
    export TRACE="$stack/trace" PULL_RC=0
    printf 'services:\n  remnawave:\n    image: %s\n' "$old" >"$stack/docker-compose.yml"
    cp "$stack/docker-compose.yml" "$stack/original"
    case "$scenario" in
      cached-override|pull-failure)
        printf 'services:\n remnawave:\n image: rwx-local:provision-fast-20261218\n pull_policy: never\n' >"$stack/docker-compose.override.yml" ;;
      user-override)
        printf 'services:\n remnawave:\n image: rwx-local:provision-fast-20261218\n pull_policy: never\n # keep my custom file\n' >"$stack/docker-compose.override.yml" ;;
    esac
    if [ -f "$stack/docker-compose.override.yml" ]; then
        cp "$stack/docker-compose.override.yml" "$stack/override-original"
    fi
    [ "$scenario" != pull-failure ] || PULL_RC=1
    update_panel_node >/dev/null
    if [ "$scenario" = pull-failure ] || [ "$scenario" = user-override ]; then
        cmp "$stack/original" "$stack/docker-compose.yml"
        cmp "$stack/override-original" "$stack/docker-compose.override.yml"
        ! grep -Fxq 'compose down' "$TRACE"
    else
        grep -Fxq "    image: $REMN_BACKEND_X" "$stack/docker-compose.yml"
        grep -Fxq 'compose up -d' "$TRACE"
        if [ "$scenario" = cached-override ]; then
            test ! -f "$stack/docker-compose.override.yml"
            b=$(latest_update_backup "$stack")
            cmp "$stack/override-original" "$b/rwx-local-provision.override.yml"
            restore_update_compose "$stack" "$b"
            cmp "$stack/override-original" "$stack/docker-compose.override.yml"
        fi
    fi
done
echo 'PASS: cached image is applied, managed override is backed up, pull failure restores files, custom overrides are preserved.'

# Roll back a snapshot taken during legacy override migration.
for scenario in conflict absent identical; do
    stack="$tmp/rollback-$scenario"
    b="$stack/backup/snapshot"
    mkdir -p "$b"
    export TRACE="$stack/trace"
    : > "$TRACE"
    printf 'services: {} # previous\n' > "$b/docker-compose.yml"
    printf 'services: {} # current\n' > "$stack/docker-compose.yml"
    cp "$stack/docker-compose.yml" "$stack/original"
    cp "$tmp/cached-override/override-original" "$b/rwx-local-provision.override.yml"
    case "$scenario" in
      conflict)
        printf 'services: {} # user override\n' > "$stack/docker-compose.override.yml"
        cp "$stack/docker-compose.override.yml" "$stack/override-original"
        if (rollback_stack_dir "$stack" "$b") >"$stack/result" 2>&1; then
            echo 'FAIL: rollback accepted a conflicting override' >&2
            exit 1
        fi
        if [ -s "$TRACE" ]; then
            echo 'FAIL: rollback called Docker with a conflicting override' >&2
            exit 1
        fi
        cmp "$stack/original" "$stack/docker-compose.yml"
        cmp "$stack/override-original" "$stack/docker-compose.override.yml"
        grep -Fq ROLLBACK_OVERRIDE_CONFLICT "$stack/result"
        ;;
      absent|identical)
        if [ "$scenario" = identical ]; then
            cp "$b/rwx-local-provision.override.yml" "$stack/docker-compose.override.yml"
        fi
        (rollback_stack_dir "$stack" "$b") >/dev/null
        cmp "$b/docker-compose.yml" "$stack/docker-compose.yml"
        cmp "$b/rwx-local-provision.override.yml" "$stack/docker-compose.override.yml"
        diff -u <(printf 'compose down\ncompose up -d\n') "$TRACE"
        ;;
    esac
done
echo 'PASS: rollback checks for conflicts before stopping Docker or restoring any files.'
