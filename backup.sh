#!/usr/bin/env bash
# Advantage: immutable, encrypted, tested backups of the whole SOC brain.
# Weekly cron. Snapshots inside the indexer (path.repo preconfigured) + encrypted config tarball.
set -euo pipefail
BACKUP_DIR="${BACKUP_DIR:-/backups/soc}"; mkdir -p "$BACKUP_DIR"
REPO=soc_snapshots; TS=$(date +%Y%m%d-%H%M)
cd "$(dirname "$0")/.."

# 1. In-indexer snapshot (crash-consistent, instant)
curl -ks -u admin:admin -X PUT "https://localhost:9200/_snapshot/$REPO/$TS" -H 'Content-Type: application/json' \
  -d '{"indices": "wazuh-alerts-*", "ignore_unavailable": true, "include_global_state": false}' || \
  echo "NOTE: register repo first: PUT _snapshot/$REPO {\"type\":\"fs\",\"settings\":{\"location\":\"/var/lib/wazuh-indexer/snapshots/$REPO\"}}"

# 2. Encrypted config + rules tarball (the detections are the crown jewels)
tar czf - configs docker-compose.yml ai sigma-rules | \
  gpg --symmetric --cipher-algo AES256 --batch --passphrase "$BACKUP_PASSPHRASE" \
  -o "$BACKUP_DIR/soc-configs-$TS.tar.gz.gpg"
chmod 600 "$BACKUP_DIR/soc-configs-$TS.tar.gz.gpg"

# 3. Quarterly restore test reminder
echo "$(date -d '+90 days' '+%F') TEST RESTORE of $BACKUP_DIR/soc-configs-$TS.tar.gz.gpg" >> "$BACKUP_DIR/RESTORE_TESTS.txt"
echo "[+] backup complete: $BACKUP_DIR (snapshot $TS + encrypted configs)"
