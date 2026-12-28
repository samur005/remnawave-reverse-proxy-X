#!/bin/bash
set -euo pipefail
# Disposable GitHub-hosted runner only. Never run this script on a real VPS.
[ "${GITHUB_ACTIONS:-}" = true ] && [ "${RUNNER_ENVIRONMENT:-}" = github-hosted ] || exit 1
[ "$(id -u)" = 0 ] || exit 1
[ ! -e /opt/remnawave ] && [ ! -e /opt/remnawave-maintenance ] || exit 1
here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
umask 077
DIR_REMNAWAVE=/opt/remnawave/
source "$here/src/modules/edition.sh"
mkdir -m 700 /opt/remnawave
cd /opt/remnawave
cleanup() { docker compose down -v >/dev/null 2>&1 || true; systemctl stop remnawave-maintenance.service || true; }
trap cleanup EXIT
save_remn_edition custom
prepare_remn_panel_assets
prepare_remn_node_image
[ "$(docker image inspect --format '{{.Os}}/{{.Architecture}}' "$REMN_BACKEND_IMAGE")" = linux/amd64 ]
[ "$(docker image inspect --format '{{.Os}}/{{.Architecture}}' "$REMN_NODE_IMAGE")" = linux/amd64 ]
pgpass=$(openssl rand -hex 20)
secret=$(openssl rand -hex 32)
metrics=$(openssl rand -hex 16)
rwx_prepare_generated_config .env
cat > .env <<EOT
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
rwx_prepare_generated_config docker-compose.yml
cat > docker-compose.yml <<EOT
services:
  remnawave-db:
    image: postgres:18.6
    env_file: .env
    volumes:
      - remnawave-db-data:/var/lib/postgresql
    healthcheck:
      test: ['CMD-SHELL', 'pg_isready -U fixture_admin -d postgres']
      interval: 3s
      timeout: 5s
      retries: 20
  remnawave-redis:
    image: valkey/valkey:9.1.2-alpine
    volumes:
      - valkey-socket:/var/run/valkey
${RWX_CACHE_MOUNT}
    command: >-
      valkey-server --save "" --appendonly no --maxmemory-policy noeviction
      --unixsocket /var/run/valkey/valkey.sock --unixsocketperm 777 --port 0
    healthcheck:
      test: ['CMD', 'valkey-cli', '-s', '/var/run/valkey/valkey.sock', 'ping']
      interval: 3s
      timeout: 5s
      retries: 20
  remnawave:
    image: ${REMN_BACKEND_IMAGE}
    ${RWX_BACKEND_PULL_LINE}
    container_name: remnawave
    env_file: .env
    volumes:
      - valkey-socket:/var/run/valkey
${RWX_MAINTENANCE_MOUNT}
    ports:
      - '127.0.0.1:3000:3000'
      - '127.0.0.1:3001:3001'
    depends_on:
      remnawave-db: {condition: service_healthy}
      remnawave-redis: {condition: service_healthy}
volumes:
  remnawave-db-data:
    name: remnawave-db-data
  valkey-socket:
    name: valkey-socket
${RWX_CACHE_VOLUME}
EOT
docker compose config -q
# Same selector as the existing installer update path: local pinned backend
# is never pulled from the unavailable GHCR package.
pull_service_text=$(docker compose config --format json | jq -er '.services | to_entries | map(select(.value.pull_policy != "never") | .key) | join("\n")')
! grep -Fxq remnawave <<<"$pull_service_text"
grep -Fxq remnawave-db <<<"$pull_service_text"
grep -Fxq remnawave-redis <<<"$pull_service_text"
mapfile -t pull_services <<<"$pull_service_text"
docker compose pull "${pull_services[@]}"
docker compose up -d
for i in {1..120}; do
    if curl -fsS --max-time 3 http://127.0.0.1:3001/health >/dev/null &&
       curl -fsS --max-time 3 -H 'x-forwarded-for: 127.0.0.1' -H 'x-forwarded-proto: https' http://127.0.0.1:3000/api/auth/status >/dev/null; then break; fi
    sleep 2
done
curl -fsS http://127.0.0.1:3001/health | jq -e '.status == "ok"'
curl -fsS -H 'x-forwarded-for: 127.0.0.1' -H 'x-forwarded-proto: https' http://127.0.0.1:3000/api/auth/status | jq -e '.response != null'
curl -fsS -H 'x-forwarded-for: 127.0.0.1' -H 'x-forwarded-proto: https' http://127.0.0.1:3000/ -o /tmp/rwx-frontend-smoke.html
grep -q '<html' /tmp/rwx-frontend-smoke.html
docker compose exec -T remnawave-db psql -U fixture_admin -d postgres -Atc 'select count(*) from _prisma_migrations where finished_at is not null and rolled_back_at is null' | grep -Fx 171
for platform in android windows; do
    docker compose exec -T remnawave-db psql -U fixture_admin -d postgres -Atc "SELECT count(*) FROM subscription_page_config c, LATERAL jsonb_array_elements(c.config #> '{platforms,$platform,apps}') app WHERE c.uuid='00000000-0000-0000-0000-000000000000' AND app->>'name'='AntiBS2client'" | grep -Fx 1
done

docker compose exec -T remnawave curl --fail --silent --unix-socket /run/remnawave-maintenance/ops.sock http://localhost/health | jq -e '.ok and .result.status == "ok"'
# Verify the actual named /data volume, not merely its declaration.
docker compose exec -T remnawave-redis valkey-cli -s /var/run/valkey/valkey.sock -n 15 SET rwx-fixture-persisted release-only | grep -Fx OK
docker compose exec -T remnawave-redis valkey-cli -s /var/run/valkey/valkey.sock SAVE | grep -Fx OK
docker compose restart remnawave-redis >/dev/null
for i in {1..30}; do
  if docker compose exec -T remnawave-redis valkey-cli -s /var/run/valkey/valkey.sock PING 2>/dev/null | grep -Fxq PONG; then break; fi
  sleep 1
done
docker compose exec -T remnawave-redis valkey-cli -s /var/run/valkey/valkey.sock -n 15 GET rwx-fixture-persisted | grep -Fx release-only

api() { curl --fail --silent --unix-socket /run/remnawave-maintenance/ops.sock -H 'Content-Type: application/json' --data "$1" http://localhost/execute; }
# Bounded diagnostic distinguishes fixture/service setup from actual backup failure.
PYTHONPATH=/opt/remnawave-maintenance python3 - <<'PY_CHECK'
import ops_backup_checker as backup,ops_restore_entry as restore
with restore.non_restore_guard():
    assert backup._backup_installed()
    assert backup._prepare_dir(True)
    assert backup._db_size()>0
print('ROOT_BACKUP_PREFLIGHT_OK')
PY_CHECK
job=$(api '{"action":"backup.create","payload":{},"confirm":true}' | jq -er '.result.jobId')
for i in {1..100}; do
  status=$(api "{\"action\":\"job.status\",\"payload\":{\"id\":\"$job\"}}")
  if jq -e '.result.state == "succeeded"' <<<"$status" >/dev/null; then break; fi
  if jq -e '.result.state == "failed"' <<<"$status" >/dev/null; then
    echo 'Backup failed' >&2
    jq -r '.result.error // "Unknown"' <<<"$status"
    PYTHONPATH=/opt/remnawave-maintenance python3 - <<'PY_DIAG'
import ops_backup_checker as backup,ops_restore_entry as restore
try:
    with restore.non_restore_guard():
        result=backup.dispatch('backup.create',{})
    print('Direct backup diagnostic:',result.get('status'),result.get('pgRestoreList'))
except Exception as error:
    print('Direct backup diagnostic error:',type(error).__name__,str(error))
    if error.__context__ is not None:
        print('Fixture exception cause:',type(error.__context__).__name__,str(error.__context__))
    from pathlib import Path
    import os,stat
    for name in ('.env','docker-compose.yml','docker-compose.override.yml','docker-compose.override.yaml','nginx.conf','Caddyfile'):
        path=Path('/opt/remnawave')/name
        if path.exists() or path.is_symlink():
            st=path.lstat()
            print('Fixture file metadata:',name,st.st_uid,oct(st.st_mode),st.st_size,st.st_nlink)

PY_DIAG
    exit 1
  fi
  sleep 2
done
jq -e '.result.state == "succeeded" and .result.result.status == "ok" and .result.result.pgRestoreList == true' <<<"$status"
docker run --rm --entrypoint sh "$REMN_NODE_IMAGE" -ec 'node --check dist/main.js; /usr/local/bin/xray version | head -1'
echo V62_RELEASE_INSTALLER_FRESH_SMOKE_OK
