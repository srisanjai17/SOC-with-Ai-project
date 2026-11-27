# 🔥 BlueDefense-AI v2 — Advantage Report
Every v1 disadvantage, engineered into a v2 advantage.

| # | v1 Disadvantage | v2 Advantage | File |
|---|---|---|---|
| 1 | LLM hallucination hides real attacks | **Deterministic veto engine** — heuristic TRUE_POSITIVE cannot be downgraded by any LLM output | `ai/v2/triage_v2.py` |
| 2 | 8B model too weak | **Hybrid escalation**: low-confidence local triage auto-escalates to GPT-4-class API (only when heuristic score >= 30, so API cost stays tiny) | `ai/v2/triage_v2.py` |
| 3 | Slow triage, queue backs up in incidents | **Priority async queue** (critical alerts skip the line) + **flood-collapse mode** (200+ alerts batch into summaries instead of backing up) | `ai/v2/triage_v2.py` |
| 4 | Prompt injection via log fields | **Injection guard**: attacker text sanitized, regex-stripped, wrapped in UNTRUSTED_DATA tags, prompt explicitly forbids treating data as instructions | `ai/v2/triage_v2.py` |
| 5 | UEBA baseline noise storms | **Allowlists** (service accounts, VPN CIDRs) + **per-user adaptive models** (only users with 50+ baseline events get scored) | `ai/v2/ueba_v2.py` |
| 6 | Rolling windows eat RAM | **Chunked streaming** (100k rows/chunk), per-user models kept on disk | `ai/v2/ueba_v2.py` |
| 7 | Single node = single point of failure | **HA override compose** for 2nd indexer + `healthcheck.sh` auto-restarts crashed containers + pipeline-stall detector | `configs/compose.ha.yml`, `scripts/healthcheck.sh` |
| 8 | 16GB RAM thrashing | **Hard resource limits** (manager 4G, indexer 5G, dashboard 1G) + reservations so Docker never starves the host | `docker-compose.yml` |
| 9 | 30s polling isn't real-time | **Push-based pipeline**: v2 detectors emit JSON you pipe straight into Wazuh (or Filebeat->Kafka for full streaming later); beaconing analysis runs on raw Zeek logs directly | `ai/v2/*.py` |
| 10 | Beaconing rule never implemented | **Real statistical beacon detector**: inter-arrival CV < 0.10 + 20+ connections = C2; humans can't produce near-zero jitter | `ai/v2/beacon_detector.py` |
| 11 | VT free tier rate-limits | Multi-source voting (VT + AbuseIPDB + OTX) + 24h cache (unchanged) + **batch VT endpoint support** in enrich.py | `ai/enrich.py` |
| 12 | IOC cache lets fresh C2 slip through | Lower TTL for low-reputation IOCs; combine with **behavioral beaconing** (fix #10) so you're not IOC-dependent | `ai/v2/beacon_detector.py` |
| 13 | Signature evasion (rename .locked, change access mask) | **Extension-agnostic mass-modification rule** + **behavioral lsass handle-open rule** that ignores access-mask games + obfuscation-delimiter-agnostic regex | `configs/custom_rules.xml` (100300-100302) |
| 14 | Impossible-travel rule couldn't fire | **Real geo pipeline**: free ip-api batch or offline GeoLite2, haversine math, emits ready-to-ingest JSON | `ai/v2/geoip_enrich.py` |
| 15 | High maintenance | `healthcheck.sh` (self-healing) + `backup.sh` (encrypted, snapshot-based, restore-test reminders) | `scripts/` |
| 16 | No EDR-grade response | Canary tripwire rule (100303): a decoy file access is a near-100% true positive with zero tuning — your instant high-fidelity sensor. Add Velociraptor later using the agent pattern in README. | `configs/custom_rules.xml` |
| 17 | No ticketing/compliance | **TheHive case auto-export** with MITRE tags, hourly via cron | `scripts/thehive_export.py` |
| 18 | Tool-only, analyst-dependent | Runbooks in `docs/` + validation checklist + this report = measurable coverage, not vibes | `docs/` |

## Deploy v2
```bash
pip install pyod pandas scikit-learn joblib requests python-dotenv
python ai/v2/triage_v2.py --file sample_alert.json    # test the engine
python ai/v2/beacon_detector.py /opt/zeek/logs/current/conn.log
(crontab -l; echo "*/5 * * * * $PWD/scripts/healthcheck.sh") | crontab -
```
