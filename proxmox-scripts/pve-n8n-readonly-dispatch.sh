#!/bin/sh
# Strict read-only SSH command dispatcher for n8n -> Proxmox VE
# Invoked via forced command="..." in /root/.ssh/authorized_keys.
set -eu

CMD="${SSH_ORIGINAL_COMMAND:-/usr/local/sbin/pve-security-collect.py}"

case "$CMD" in
  "/usr/local/sbin/pve-security-collect.py"|"cd / ; /usr/local/sbin/pve-security-collect.py")
    exec /usr/local/sbin/pve-security-collect.py
    ;;
  "/usr/local/sbin/pve-ops-events-collect.py"|"cd / ; /usr/local/sbin/pve-ops-events-collect.py")
    exec /usr/local/sbin/pve-ops-events-collect.py --days 7
    ;;
  "/usr/local/sbin/pve-ops-events-collect.py --days 7"|"cd / ; /usr/local/sbin/pve-ops-events-collect.py --days 7")
    exec /usr/local/sbin/pve-ops-events-collect.py --days 7
    ;;
  "/usr/local/sbin/pve-ops-events-collect.py --days 1"|"cd / ; /usr/local/sbin/pve-ops-events-collect.py --days 1")
    exec /usr/local/sbin/pve-ops-events-collect.py --days 1
    ;;
  "/usr/local/sbin/pve-temp-collect.sh"|"cd / ; /usr/local/sbin/pve-temp-collect.sh")
    exec /usr/local/sbin/pve-temp-collect.sh
    ;;
  *)
    echo "ERROR: Command not permitted by n8n read-only SSH policy: $CMD" >&2
    exit 126
    ;;
esac
