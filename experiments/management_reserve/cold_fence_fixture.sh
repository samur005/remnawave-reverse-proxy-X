#!/usr/bin/env bash
set -euo pipefail
[ "${GITHUB_ACTIONS:-}" = true ] && [ "${RUNNER_ENVIRONMENT:-}" = github-hosted ] && [ "$(id -u)" = 0 ]
src=$(cd "$(dirname "$0")" && pwd)
root=$(mktemp -d /tmp/rwx-cold-fence.XXXXXX)
chmod 700 "$root"; umask 077
net=rwx-fence-lab
pg=rwx-fence-pg
cache=rwx-fence-cache
app=rwx-fence-backend
image='ghcr.io/samur005/backend-x:3.4.11-x.37-v63-rc11-panel-ip'
! docker network inspect "$net" >/dev/null 2>&1
for c in "$pg" "$cache" "$app" rwx-fence-extra-pg rwx-fence-extra-cache rwx-fence-init; do ! docker inspect "$c" >/dev/null 2>&1; done
cleanup(){
  rc=$?
  if [ "$rc" != 0 ]; then
    echo '=== fixture health summary ===' >&2
    docker ps -a --format '{{.Names}} {{.Status}}' | grep rwx-fence || true
    docker logs --tail 30 "$app" 2>&1 || true
  fi
  for c in "$app" rwx-fence-extra-pg rwx-fence-extra-cache rwx-fence-init "$cache" "$pg"; do docker rm -f "$c" >/dev/null 2>&1 || true; done
  docker network rm "$net" >/dev/null 2>&1 || true
  rm -rf -- "$root"
  exit "$rc"
}
trap cleanup EXIT
# Exact RC11 product backend artifact, no source/release modifications.
curl -fLsS --retry 3 https://github.com/samur005/backend-X/releases/download/3.4.11-x.37-v63-rc11-panel-ip/image-3.4.11-x.37-v63-rc11-panel-ip-linux-amd64.tar.gz -o "$root/backend.tar.gz"
printf '%s  %s\n' cb98964f8a01cd11cd40c4059d6e52e3e743fbf7235db883deabd06c205ab766 "$root/backend.tar.gz" | sha256sum -c -
test "$(stat -c %s "$root/backend.tar.gz")" = 179299867
gzip -t "$root/backend.tar.gz"; docker load -i "$root/backend.tar.gz"
found=$(docker image inspect "$image" --format '{{.Id}}')
test "$found" = sha256:69d9dc75d197259d18aa6858f84e315e9d861f02b4e289c1662d6c640977dd8b || test "$found" = sha256:e7cd90e48ba1b4c874694d11896f55363eca6b574c11b982c7c5636115b1122d
docker pull postgres:18.6
docker pull valkey/valkey:9.1.2-alpine
docker network create --internal --subnet 10.239.31.0/24 --gateway 10.239.31.1 "$net" >/dev/null
test "$(docker network inspect "$net" --format '{{.Internal}}')" = true
ownerpg=$(openssl rand -hex 24); runtimepg=$(openssl rand -hex 24)
ownercache=$(openssl rand -hex 24); runtimecache=$(openssl rand -hex 24)
jq -n --arg a "$ownercache" --arg b "$runtimecache" '{cacheOwner:$a,cacheRuntime:$b}' > "$root/config.json"
printf 'POSTGRES_USER=fence_owner\nPOSTGRES_PASSWORD=%s\nPOSTGRES_DB=postgres\n' "$ownerpg" > "$root/pg.env"
printf 'user default off\nuser fence_owner on >%s ~* &* +@all\nuser fence_runtime on >%s ~* &* +@all\n' "$ownercache" "$runtimecache" > "$root/users.acl"
docker run -d --network "$net" --ip 10.239.31.11 --name "$pg" --env-file "$root/pg.env" postgres:18.6 >/dev/null
docker run -d --network "$net" --ip 10.239.31.12 --name "$cache" --user 0 --entrypoint valkey-server \
  -v "$root/users.acl:/run/fence-users.acl:ro" valkey/valkey:9.1.2-alpine --bind 0.0.0.0 --port 6379 --aclfile /run/fence-users.acl --save "" --appendonly no >/dev/null
redis_owner(){ docker exec -e VALKEYCLI_AUTH="$ownercache" "$cache" valkey-cli --user fence_owner --raw "$@"; }
pg_owner(){ docker exec "$pg" psql -U fence_owner -d postgres -v ON_ERROR_STOP=1 -At "$@"; }
for i in $(seq 1 60); do
  if docker exec "$pg" pg_isready -U fence_owner -d postgres >/dev/null 2>&1 && redis_owner PING 2>/dev/null | grep -Fxq PONG; then break; fi
  sleep 1
done
docker exec "$pg" pg_isready -U fence_owner -d postgres
redis_owner PING | grep -Fx PONG
# Separate bootstrap container has the owner DB credential and is destroyed
# before actual runtime workers start. Runtime process environment has only
# runtime-role credentials; no owner credential is supplied to the backend.
secret=$(openssl rand -hex 32); metrics=$(openssl rand -hex 16)
cat > "$root/common.env" <<EOF
APP_SECRET=$secret
FRONT_END_DOMAIN=*
PANEL_DOMAIN=fixture.invalid
SUB_PUBLIC_DOMAIN=fixture.invalid/sub
METRICS_USER=fixture
METRICS_PASS=$metrics
APP_PORT=3000
METRICS_PORT=3001
API_INSTANCES=2
WORKER_INSTANCES=2
REDIS_HOST=$cache
REDIS_PORT=6379
REDIS_DB=1
REDIS_USERNAME=fence_runtime
REDIS_PASSWORD=$runtimecache
IS_TELEGRAM_NOTIFICATIONS_ENABLED=false
WEBHOOK_ENABLED=false
DISABLE_FRONTEND=false
TZ=UTC
EOF
cp "$root/common.env" "$root/init.env"
printf 'DATABASE_URL=postgresql://fence_owner:%s@%s:5432/postgres?schema=public\nDIRECT_URL=postgresql://fence_owner:%s@%s:5432/postgres?schema=public\n' "$ownerpg" "$pg" "$ownerpg" "$pg" >> "$root/init.env"
docker run --rm --name rwx-fence-init --network "$net" --ip 10.239.31.15 --env-file "$root/init.env" "$image" /bin/true
! docker inspect rwx-fence-init >/dev/null 2>&1
pg_owner -c 'SELECT count(*) FROM _prisma_migrations WHERE finished_at IS NOT NULL AND rolled_back_at IS NULL' | grep -Fx 171
# Explicit isolated runtime role. Broad fixture DML mirrors current backend
# expectations; production least-privilege role design remains unqualified.
docker exec -i "$pg" psql -U fence_owner -d postgres -v ON_ERROR_STOP=1 >/dev/null <<SQL
CREATE ROLE fence_runtime LOGIN PASSWORD '$runtimepg' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION;
GRANT CONNECT ON DATABASE postgres TO fence_runtime;
GRANT USAGE ON SCHEMA public TO fence_runtime;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO fence_runtime;
GRANT USAGE, SELECT, UPDATE ON ALL SEQUENCES IN SCHEMA public TO fence_runtime;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA public TO fence_runtime;
SQL
cp "$root/common.env" "$root/runtime.env"
printf 'DATABASE_URL=postgresql://fence_runtime:%s@%s:5432/postgres?schema=public\nDIRECT_URL=postgresql://fence_runtime:%s@%s:5432/postgres?schema=public\n' "$runtimepg" "$pg" "$runtimepg" "$pg" >> "$root/runtime.env"
# Exact published runtime entrypoints; skip only bootstrap that ran already.
docker run -d --network "$net" --ip 10.239.31.10 --name "$app" --env-file "$root/runtime.env" --entrypoint pm2-runtime "$image" start ecosystem.config.js --env production >/dev/null
wait_ready(){
 for i in $(seq 1 120); do
   if docker exec "$app" curl -fsS --max-time 3 http://127.0.0.1:3001/health >/dev/null 2>&1 &&
      docker exec "$app" curl -fsS --max-time 3 -H 'x-forwarded-for: 127.0.0.1' -H 'x-forwarded-proto: https' -H 'X-Remnawave-Client-Type: browser' -H 'Accept: application/json' http://127.0.0.1:3000/api/auth/status >/dev/null 2>&1; then break; fi
   sleep 1
 done
 docker exec "$app" curl -fsS http://127.0.0.1:3001/health | jq -e '.status=="ok"'
}
wait_ready
# Real API producer creates ordinary subscriber with actual product code.
pw="Fixture1-$(openssl rand -hex 10)"
token=$(docker exec "$app" curl -fsS -H 'x-forwarded-for: 127.0.0.1' -H 'x-forwarded-proto: https' -H 'X-Remnawave-Client-Type: browser' -H 'Accept: application/json' -H 'Content-Type: application/json' \
  -d "$(jq -nc --arg u fence_fixture_admin --arg p "$pw" '{username:$u,password:$p}')" \
  http://127.0.0.1:3000/api/auth/register | jq -er '.response.accessToken')
docker exec "$app" curl -fsS -H 'x-forwarded-for: 127.0.0.1' -H 'x-forwarded-proto: https' -H 'X-Remnawave-Client-Type: browser' -H 'Accept: application/json' -H "Authorization: Bearer $token" -H 'Content-Type: application/json' \
  -d '{"username":"rwx_fence_subscriber","expireAt":"2027-12-31T12:00:00.000Z","trafficLimitBytes":1073741824}' \
  http://127.0.0.1:3000/api/users | jq -e '.response.username=="rwx_fence_subscriber"'
pg_owner -c "SELECT count(*) FROM public.users WHERE username='rwx_fence_subscriber'" | grep -Fx 1
sleep 4
python3 "$src/cold_fence_lab.py" "$root" probe
# A live extra DB client with the same runtime credentials must prevent
# authority despite the expected product process inventory.
docker run -d --name rwx-fence-extra-pg --network "$net" --ip 10.239.31.13 -e PGPASSWORD="$runtimepg" postgres:18.6 \
  psql -h "$pg" -U fence_runtime -d postgres -c 'SELECT pg_sleep(60)' >/dev/null
for i in $(seq 1 20); do
  if pg_owner -c "SELECT count(*) FROM pg_stat_activity WHERE usename='fence_runtime' AND host(client_addr)='10.239.31.13'" | grep -Fxq 1; then break; fi
  sleep 1
done
pg_owner -c "SELECT count(*) FROM pg_stat_activity WHERE usename='fence_runtime' AND host(client_addr)='10.239.31.13'" | grep -Fx 1
if python3 "$src/cold_fence_lab.py" "$root" probe; then exit 1; fi
test ! -e "$root/journal.json"
docker rm -f rwx-fence-extra-pg >/dev/null
# Explicitly terminate the now-orphaned isolated test client; not production.
pg_owner -c "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename='fence_runtime' AND host(client_addr)='10.239.31.13'" >/dev/null
# A separate authenticated legacy/producer connection to Valkey must refuse.
docker run -d --name rwx-fence-extra-cache --network "$net" --ip 10.239.31.14 -e VALKEYCLI_AUTH="$runtimecache" --entrypoint valkey-cli valkey/valkey:9.1.2-alpine \
  -h "$cache" --user fence_runtime SUBSCRIBE rwx-fixture-extra >/dev/null
for i in $(seq 1 20); do
  if redis_owner CLIENT LIST | grep -F 'addr=10.239.31.14:' | grep -Fq 'user=fence_runtime'; then break; fi
  sleep 1
done
redis_owner CLIENT LIST | grep -F 'addr=10.239.31.14:' | grep -Fq 'user=fence_runtime'
if python3 "$src/cold_fence_lab.py" "$root" probe; then exit 1; fi
test ! -e "$root/journal.json"
docker rm -f rwx-fence-extra-cache >/dev/null
for i in $(seq 1 15); do
  if ! redis_owner CLIENT LIST | grep -Fq 'addr=10.239.31.14:'; then break; fi
  sleep 1
done
echo ACTUAL_UNKNOWN_DB_AND_VALKEY_RUNTIME_CLIENTS_REFUSED
python3 "$src/cold_fence_lab.py" "$root" close
# The verified cold window still refuses actual old credentials from an
# independent process, not just a local admission boolean.
if docker run --rm --network "$net" --ip 10.239.31.13 -e PGPASSWORD="$runtimepg" postgres:18.6 psql -h "$pg" -U fence_runtime -d postgres -c 'SELECT 1' >"$root/oldpg.log" 2>&1; then exit 1; fi
grep -q 'not permitted to log in' "$root/oldpg.log"
out=$(docker run --rm --network "$net" --ip 10.239.31.14 -e VALKEYCLI_AUTH="$runtimecache" --entrypoint valkey-cli valkey/valkey:9.1.2-alpine -h "$cache" --user fence_runtime PING 2>&1 || true)
grep -Eq 'WRONGPASS|NOAUTH' <<<"$out"
! grep -Fxq PONG <<<"$out"
echo ACTUAL_OLD_RUNTIME_CREDENTIALS_BLOCKED
# New coordinator process verifies the journal against actual role and process
# state. An unexpected DB login reopening must invalidate the assertion.
python3 "$src/cold_fence_lab.py" "$root" verify
pg_owner -c 'ALTER ROLE fence_runtime LOGIN' >/dev/null
if python3 "$src/cold_fence_lab.py" "$root" verify; then exit 1; fi
pg_owner -c 'ALTER ROLE fence_runtime NOLOGIN' >/dev/null
python3 "$src/cold_fence_lab.py" "$root" verify
echo RESTART_REVALIDATION_AND_TAMPER_REFUSAL_OK
# Explicit fixture operator recovery; never auto reopen unknown journal.
python3 "$src/cold_fence_lab.py" "$root" reopen-explicit
wait_ready
pg_owner -c "SELECT count(*) FROM public.users WHERE username='rwx_fence_subscriber'" | grep -Fx 1
docker exec "$app" curl -fsS -H 'x-forwarded-for: 127.0.0.1' -H 'x-forwarded-proto: https' -H 'X-Remnawave-Client-Type: browser' -H 'Accept: application/json' -H "Authorization: Bearer $token" \
  http://127.0.0.1:3000/api/users | jq -e '[.response.users[].username] | index("rwx_fence_subscriber") != null'
echo ACTUAL_BACKEND_COLD_WINDOW_REOPEN_AND_SUBSCRIBER_PRESERVED
echo COLD_FLEET_LAB_ONLY_NO_AUTOMATIC_FALLBACK_AUTHORITY
