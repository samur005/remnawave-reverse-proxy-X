#!/bin/bash
# Real isolated image test only. Does not read real environment or send a
# request to the production API. Only runs two disposable fixture containers.
set -euo pipefail
[ "${1:-}" = --verify-image ] || { echo 'Pass --verify-image explicitly' >&2; exit 2; }
[ "$(id -u)" = 0 ] || { echo 'Run as root' >&2; exit 2; }
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
asset="$here/../src/modules/ops_orion_index.html"
fixture="$here/ops_subscription_page_image_fixture.cjs"
[ -s "$asset" ] && [ -s "$fixture" ]
[ "$(sha256sum "$asset" | cut -d' ' -f1)" = 131f5884e490394fa12c8048278874299075c139ef9289cc823f6f40d06f3029 ]
# Respect production resources; no image downloads or new network.
available=$(awk '/^MemAvailable:/{print $2}' /proc/meminfo)
[ "${available:-0}" -ge 786432 ] || { echo 'Insufficient free memory for safe isolated image test' >&2; exit 2; }
image=$(docker inspect --type container --format '{{.Image}}' remnawave-subscription-page)
[[ "$image" =~ ^sha256:[a-f0-9]{64}$ ]]
[ "$(docker image inspect --format '{{.Id}}' "$image")" = "$image" ]
dir=$(mktemp -d /tmp/rwx-page-image-fixture.XXXXXXXX)
token=$(cat /proc/sys/kernel/random/uuid | tr -d '-')
name=""
cleanup() {
    # Never remove any real service: exact fresh name and ownership marker.
    if [ -n "$name" ]; then
        label=$(docker inspect --type container --format '{{index .Config.Labels "rwx.page.fixture"}}' "$name" 2>/dev/null || true)
        if [ "$label" = "$token" ]; then docker rm -f "$name" >/dev/null 2>&1 || true; fi
    fi
    rm -rf -- "$dir"
}
trap cleanup EXIT
install -m 644 "$asset" "$dir/index.html"
for mode in standard orion; do
    name="rwx-page-fixture-$token-$mode"
    args=(--rm --name "$name" --label "rwx.page.fixture=$token" --network none --read-only
        --tmpfs /tmp:rw,noexec,nosuid,size=32m --user 1000:1000 --cap-drop ALL --security-opt no-new-privileges
        --pids-limit 96 --memory 384m --cpus 0.5 --pull never --log-driver none --entrypoint node -i)
    if [ "$mode" = orion ]; then
        args+=(--mount "type=bind,src=$dir/index.html,dst=/opt/app/frontend/index.html,readonly")
    fi
    timeout 90 docker run "${args[@]}" "$image" - "$mode" < "$fixture"
    # --rm removes it. No lingering container with owned fixture label.
    if docker inspect "$name" >/dev/null 2>&1; then echo 'Fixture container still present' >&2;exit 1;fi
    name=""
done
echo 'RWX_ISOLATED_IMAGE_TESTS_OK'
