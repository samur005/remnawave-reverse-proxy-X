#!/bin/bash
set -Eeuo pipefail
test "${GITHUB_ACTIONS:-}" = true
test "${RUNNER_ENVIRONMENT:-}" = github-hosted
test "${GITHUB_REPOSITORY:-}" = samur005/remnawave-reverse-proxy-X
test "${GITHUB_REF:-}" = refs/heads/qualification/restore-http-rwx63
test "$(id -u)" = 0
test ! -e /opt/remnawave
test ! -e /opt/remnawave-maintenance
test ! -e /var/lib/remnawave-maintenance
test -z "$(docker ps -aq)"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
fixture="$here/tests/restore_http_fixture"
umask 077
# Exact verified release artifact; no test image is uploaded or tagged to a registry.
curl -fsSL --retry 3 --max-time 240 https://github.com/samur005/backend-X/releases/download/3.4.11-x.37-v63-rc6-lock/image-3.4.11-x.37-v63-rc6-lock-linux-amd64.tar.gz -o /tmp/rwx-restore-fixture-source.tar.gz
echo "5436864c829320c293d37c304660c87e48c7c5dfdd05c27037c5a16c453fce13  /tmp/rwx-restore-fixture-source.tar.gz" | sha256sum -c -
docker load -i /tmp/rwx-restore-fixture-source.tar.gz
rm /tmp/rwx-restore-fixture-source.tar.gz
src=ghcr.io/samur005/backend-x:3.4.11-x.37-v63-rc6-lock
id="$(docker image inspect --format '{{.Id}}' "$src")"
case "$id" in
 sha256:ffd7aa4399b523bb5272777845616dd6d12f43329399df625169b6d8ff1c7258|sha256:3549de50acf410cd436bafa1afbc0338b16642698c464af92a243750025c4ebc) ;;
 *) echo 'Unexpected source backend ID' >&2; exit 1 ;;
esac
test "$(docker image inspect --format '{{index .Config.Labels "io.remnawave.restore-cache-seed-guard"}}' "$src")" = v2
# Exercise shipped compiled transport implementation with the one gate active
# on an isolated local child image. Exact copied source image remains unchanged.
js="$(docker run --rm --network none --entrypoint sh "$src" -c 'find /opt/app/dist -type f -name maintenance.transport.js')"
test "$(wc -l <<< "$js")" = 1
test -n "$js"; test "${js#/opt/app/dist/}" != "$js"
cid="$(docker create --network none "$src")"
docker cp "$cid:$js" /tmp/rwx-restore-transport.js
python3 - <<'PY'
from pathlib import Path
p=Path('/tmp/rwx-restore-transport.js')
raw=p.read_bytes()
a=b'exports.RESTORE_TRANSPORT_WRITES_ENABLED = false;'; b=b'exports.RESTORE_TRANSPORT_WRITES_ENABLED = true;'
assert raw.count(a)==1 and raw.count(b)==0
candidate=raw.replace(a,b,1)
assert candidate.replace(b,a,1)==raw
p.write_bytes(candidate)
PY
docker cp /tmp/rwx-restore-transport.js "$cid:$js"
docker commit "$cid" rwx-restore-ci/fixture-only:transport-on >/dev/null
docker rm "$cid" >/dev/null
rm /tmp/rwx-restore-transport.js
test "$(docker image inspect --format '{{.Id}}' "$src")" = "$id"
test "$(docker image inspect --format '{{index .Config.Labels "io.remnawave.restore-cache-seed-guard"}}' rwx-restore-ci/fixture-only:transport-on)" = v2
echo EXACT_RELEASE_IMAGE_TEST_ONLY_TRANSPORT_GATE_DERIVATION_OK
# Host exact stable install; assert gates remain disabled initially.
bash "$here/src/modules/ops-install.sh" --install
mkdir -m 700 /opt/remnawave
touch /opt/remnawave/.rwx-ci-disposable
install -m 600 "$fixture/docker-compose.yml" /opt/remnawave/docker-compose.yml
install -m 600 "$fixture/nginx.conf" /opt/remnawave/nginx.conf
cleanup() {
  systemctl stop remnawave-maintenance.service || true
  (cd /opt/remnawave; docker compose down -v >/dev/null 2>&1 || true)
}
trap cleanup EXIT
pgpass="$(openssl rand -hex 24)"; secret="$(openssl rand -hex 32)"; metrics="$(openssl rand -hex 24)"
cat >/opt/remnawave/.env <<EOT
POSTGRES_USER=fixture_admin
POSTGRES_PASSWORD=$pgpass
POSTGRES_DB=postgres
DATABASE_URL=postgresql://fixture_admin:$pgpass@remnawave-db:5432/postgres?schema=public
DIRECT_URL=postgresql://fixture_admin:$pgpass@remnawave-db:5432/postgres?schema=public
APP_SECRET=$secret
FRONT_END_DOMAIN=*
PANEL_DOMAIN=fixture.invalid
SUB_PUBLIC_DOMAIN=fixture.invalid/sub
METRICS_USER=fixture
METRICS_PASS=$metrics
APP_PORT=3000
METRICS_PORT=3001
API_INSTANCES=1
WORKER_INSTANCES=1
REDIS_SOCKET=/var/run/valkey/valkey.sock
REDIS_DB=1
IS_TELEGRAM_NOTIFICATIONS_ENABLED=false
WEBHOOK_ENABLED=false
DISABLE_FRONTEND=false
TZ=UTC
EOT
cd /opt/remnawave
docker compose config -q
docker compose pull remnawave-db remnawave-redis remnawave-subscription-page remnawave-nginx
# Avoid accidental pulls of the local derived image.
docker compose up --no-start --pull never remnawave-db remnawave-redis remnawave
# Test through actual API with the same real socket mounted from systemd daemon.
timeout 900 python3 -B "$fixture/test_http_restore.py"
