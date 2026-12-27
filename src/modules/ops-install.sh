#!/bin/bash
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "Run as root"; exit 1; }
[ "${1:-}" = --install ] || { echo "Pass --install explicitly"; exit 1; }
umask 077
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
target=/opt/remnawave-maintenance
install -d -m 700 "$target"
for file in ops_daemon.py ops_components.py ops_backup_checker.py ops_netbird.py ops_bridge.py ops_ssh_enrollment.py ops_node_install.py; do
    test -s "$here/$file"
    python3 -m py_compile "$here/$file"
    install -m 600 "$here/$file" "$target/$file.new"
done
for file in ops_daemon.py ops_components.py ops_backup_checker.py ops_netbird.py ops_bridge.py ops_ssh_enrollment.py ops_node_install.py; do
    mv -f "$target/$file.new" "$target/$file"
done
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
