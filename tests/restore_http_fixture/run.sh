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
# The release uses a minified Rspack bundle, so the transport flag cannot
# safely be patched in the compiled binary. Recompile exact Git source with
# one audited boolean change, and install only resulting app.js in a local
# disposable child image. No source production gate or registry modified.
build=/tmp/rwx-restore-ci-backend
test ! -e "$build"
mkdir -m 700 "$build"
git -C "$build" init -q
git -C "$build" fetch --depth=1 https://github.com/samur005/backend-X.git 340fd198d1a36a721abc24919c951b1e6ee5ccae
git -C "$build" checkout --detach -q FETCH_HEAD
test "$(git -C "$build" rev-parse HEAD)" = 340fd198d1a36a721abc24919c951b1e6ee5ccae
python3 - "$build/src/modules/maintenance/maintenance.transport.ts" <<'PY'
from pathlib import Path
import sys
p=Path(sys.argv[1])
raw=p.read_bytes()
a=b'export const RESTORE_TRANSPORT_WRITES_ENABLED: boolean = false;';b=b'export const RESTORE_TRANSPORT_WRITES_ENABLED: boolean = true;'
assert raw.count(a)==1 and raw.count(b)==0
candidate=raw.replace(a,b,1)
assert candidate.replace(b,a,1)==raw
p.write_bytes(candidate)
PY
test "$(git -C "$build" diff --name-only)" = src/modules/maintenance/maintenance.transport.ts
docker run --rm -v "$build:/opt/app" -w /opt/app node:24.22-trixie-slim sh -ec 'npm ci --prefer-offline --no-audit --no-fund; npm run migrate:generate; npm run build; test -s dist/app.js; node --check dist/app.js'
test -s "$build/dist/app.js"
test -s "$build/dist/processors.js"
cid="$(docker create --network none "$src")"
docker cp "$build/dist/app.js" "$cid:/opt/app/dist/app.js"
docker commit "$cid" rwx-restore-ci/fixture-only:transport-on >/dev/null
docker rm "$cid" >/dev/null
test "$(docker image inspect --format '{{.Id}}' "$src")" = "$id"
test "$(docker image inspect --format '{{index .Config.Labels "io.remnawave.restore-cache-seed-guard"}}' rwx-restore-ci/fixture-only:transport-on)" = v2
echo EXACT_RELEASE_SOURCE_RECOMPILED_TEST_ONLY_TRANSPORT_GATE_OK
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
chmod 600 /opt/remnawave/.env
# Backup preflight deliberately rejects group/world-writable config. Verify the
# runner's filesystem permissions explicitly, rather than depending on umask.
test "$(stat -c '%u:%a' /opt/remnawave/.env)" = 0:600
cd /opt/remnawave
docker compose config -q
docker compose pull remnawave-db remnawave-redis remnawave-subscription-page remnawave-nginx
# Avoid accidental pulls of the local derived image.
docker compose up --no-start --pull never remnawave-db remnawave-redis remnawave
# Test through actual API with the same real socket mounted from systemd daemon.
timeout 900 python3 -B "$fixture/test_http_restore.py"
