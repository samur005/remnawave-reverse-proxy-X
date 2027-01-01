#!/bin/bash
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "Run as root"; exit 1; }
[ "${1:-}" = --install ] || { echo "Pass --install explicitly"; exit 1; }
umask 077
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
target=/opt/remnawave-maintenance
state=/var/lib/remnawave-maintenance
# Persistent restore-only guard: never share the daemon's transient socket
# RuntimeDirectory. Refuse an unsafe existing directory rather than chmod or
# replace it. The root-owned private parent limits lock-path races to trusted
# root processes, and all maintenance operations use this same lock.
python3 - "$state" <<'RWX_RESTORE_INSTALL_GUARD'
import os,stat,sys
from pathlib import Path
root=Path(sys.argv[1])
for path in (root,root/"restore-seed"):
    path.mkdir(mode=0o700,exist_ok=True)
    s=path.lstat()
    if not stat.S_ISDIR(s.st_mode) or s.st_uid!=0 or s.st_mode&0o077:
        raise SystemExit("Unsafe restore state directory")
fd=os.open(root/"restore-operation.lock",os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW|os.O_NONBLOCK,0o600)
try:
    s=os.fstat(fd)
    if not stat.S_ISREG(s.st_mode) or s.st_uid!=0 or s.st_mode&0o077 or s.st_nlink!=1:
        raise SystemExit("Unsafe restore operation lock")
finally:os.close(fd)
RWX_RESTORE_INSTALL_GUARD
exec 9<>"$state/restore-operation.lock"
flock -xn 9 || { echo "Maintenance or restore operation is busy" >&2; exit 1; }
for marker in "$state/restore-seed/restore-cache-seed.json" /run/remnawave-maintenance/restore-cache-seed.json; do
    if [ -e "$marker" ] || [ -L "$marker" ]; then
        echo "Unfinished restore seed guard: maintenance update refused" >&2; exit 1
    fi
done
# Use the currently installed journal reader, not the incoming version, so
# an upgrade cannot reinterpret or invalidate a prior unfinished journal.
if [ -e "$state/restore/active.json" ] || [ -L "$state/restore/active.json" ]; then
    PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$target" python3 -c 'from pathlib import Path; import ops_restore_entry as old; import sys; sys.exit(1 if old.maintenance_blocked(Path(sys.argv[1])) else 0)' "$state" || {
        echo "Unfinished or unreadable restore: maintenance update refused" >&2; exit 1;
    }
fi
install -d -m 700 "$target"
for file in ops_daemon.py ops_components.py ops_certificates.py ops_backup_checker.py ops_netbird.py ops_netbird_setup.py ops_netbird_fixed_runtime.py ops_bridge.py ops_reverse_cascade.py ops_direct_cascade.py ops_management_tunnel.py ops_ssh_enrollment.py ops_node_install.py ops_warp.py ops_warp_remote.py ops_cdn4g.py ops_inbound_template.py ops_subscription_rules.py ops_subscription_presets.py ops_subscription_page.py ops_subscription_themes.py ops_telegram_backup.py ops_backup_restore.py ops_restore_live.py ops_restore_entry.py ops_restore_ingress.py ops_restore_postgres.py ops_restore_cache.py ops_restore_coordinator.py ops_restore_transaction.py ops_restore_cache_snapshot.py ops_restore_stock_adapter.py ops_restore_cache_migration_plan.py ops_restore_seed_guard.py; do
    test -s "$here/$file"
    python3 -m py_compile "$here/$file"
    install -m 600 "$here/$file" "$target/$file.new"
done
test -s "$here/ops_orion_index.html"
[ "$(sha256sum "$here/ops_orion_index.html" | cut -d' ' -f1)" = "131f5884e490394fa12c8048278874299075c139ef9289cc823f6f40d06f3029" ]
install -m 600 "$here/ops_orion_index.html" "$target/ops_orion_index.html.new"
for file in ops_daemon.py ops_components.py ops_certificates.py ops_backup_checker.py ops_netbird.py ops_netbird_setup.py ops_netbird_fixed_runtime.py ops_bridge.py ops_reverse_cascade.py ops_direct_cascade.py ops_management_tunnel.py ops_ssh_enrollment.py ops_node_install.py ops_warp.py ops_warp_remote.py ops_cdn4g.py ops_subscription_rules.py ops_subscription_presets.py ops_subscription_page.py ops_subscription_themes.py ops_telegram_backup.py ops_backup_restore.py ops_restore_live.py ops_restore_entry.py ops_restore_ingress.py ops_restore_postgres.py ops_restore_cache.py ops_restore_coordinator.py ops_restore_transaction.py ops_restore_cache_snapshot.py ops_restore_stock_adapter.py ops_restore_cache_migration_plan.py ops_restore_seed_guard.py; do
    mv -f "$target/$file.new" "$target/$file"
done
mv -f "$target/ops_orion_index.html.new" "$target/ops_orion_index.html"
install -m 644 "$here/remnawave-maintenance.service" /etc/systemd/system/remnawave-maintenance.service
systemctl daemon-reload
systemctl enable remnawave-maintenance.service
systemctl restart remnawave-maintenance.service
for i in {1..20}; do
    if curl --silent --fail --max-time 2 --unix-socket /run/remnawave-maintenance/ops.sock http://localhost/health; then echo; exit 0; fi
    sleep 1
done
echo 'Maintenance service failed to start' >&2
exit 1
