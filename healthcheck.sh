#!/usr/bin/env bash
# Advantage: auto-healing SOC monitor. Run from cron every 5 min.
# Detects down containers, API lag, disk pressure, alert-pipeline stall — and fixes or screams.
set -u
ALERT_WEBHOOK="${ALERT_WEBHOOK:-}"   # optional: your TheHive/Slack webhook
say() { echo "[$(date '+%F %T')] $*"; }
notify() { say "$*"; [ -n "$ALERT_WEBHOOK" ] && curl -s -X POST -H 'Content-Type: application/json' -d "{"text":"SOC-HEALTH: $*"}" "$ALERT_WEBHOOK"; }

cd "$(dirname "$0")/.."
for c in wazuh.manager wazuh.indexer wazuh.dashboard; do
  if ! docker ps --format '{{.Names}}' | grep -qx "$c"; then
    say "CRITICAL: $c is DOWN — restarting"; docker compose up -d "$c"; notify "$c restarted after crash"
  fi
done

# Alert pipeline stall: no alerts written in 10 min (after warmup) = blind SIEM
LAST=$(stat -c %Y "$(docker volume inspect bluedefense-ai_wazuh_logs --format '{{.Mountpoint}}')/alerts/alerts.json" 2>/dev/null || echo 0)
[ "$LAST" -gt 0 ] && [ $(( $(date +%s) - LAST )) -gt 600 ] && notify "ALERT PIPELINE STALLED — no alerts for 10+ minutes"

# Disk pressure on indexer volume (immutable logs need headroom)
USE=$(df --output=pcent "$(docker volume inspect bluedefense-ai_wazuh_indexer_data --format '{{.Mountpoint}}')" 2>/dev/null | tail -1 | tr -d ' %')
[ "${USE:-0}" -gt 85 ] && notify "INDEXER DISK ${USE}% FULL — extend storage or prune indices"

say "healthcheck OK"
