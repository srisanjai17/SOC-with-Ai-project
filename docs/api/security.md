# Security, Threat Intel & Response

> Threat intelligence, IOC enrichment, kill chain, firewall, phishing and file scanning.

**52 endpoints** | Source: OpenAPI schema | Generator: `scripts/generate_readme.py`

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/db/alert-stats` | Get persistent alert statistics |
| GET | `/api/db/alerts` | Query persisted alerts with filtering and pagination |
| GET | `/api/db/audit` | Query persisted audit log |
| GET | `/api/db/export` | Export data as JSON |
| GET | `/api/db/file-scans` | Query persisted file scan results |
| GET | `/api/db/health` | Database health and row counts |
| GET | `/api/db/incidents` | Query persisted incidents |
| GET | `/api/db/queue-stats` | Message queue statistics |
| GET | `/api/db/traffic` | Query persisted traffic logs |
| GET | `/api/feeds` | List all threat intelligence feeds |
| POST | `/api/feeds/configure` | Configure a threat feed with API key |
| POST | `/api/feeds/query` | Query IOCs across all feeds |
| POST | `/api/feeds/{feed_name}/sync` | Sync IOCs from a threat feed |
| GET | `/api/hunt/history` | Get query execution history |
| POST | `/api/hunt/query` | Execute a threat hunting query |
| GET | `/api/hunt/saved` | Get saved threat hunting queries |
| GET | `/api/hunt/stats` | Threat hunting engine statistics |
| GET | `/api/incident/active` | Get all active incidents |
| GET | `/api/incident/blocked-ips` | Get all blocked IPs |
| GET | `/api/incident/history` | Get incident history |
| POST | `/api/incident/respond` | Respond to a detected threat |
| GET | `/api/incident/stats` | Get incident responder statistics |
| GET | `/api/incident/{incident_id}` | Get specific incident details |
| POST | `/api/incident/{incident_id}/close` | Close an incident |
| GET | `/api/killchain/campaigns` | Get recent kill chain campaigns |
| GET | `/api/killchain/mitre` | Get MITRE ATT&CK techniques observed |
| GET | `/api/killchain/paths` | Get attack paths through kill chain |
| POST | `/api/killchain/run` | Run a full kill chain attack campaign |
| GET | `/api/killchain/stages` | Get kill chain stage summary |
| GET | `/api/killchain/stats` | Kill chain timeline statistics |
| GET | `/api/killchain/timeline` | Get attack timeline |
| GET | `/api/soar/executions` | Get recent playbook executions |
| GET | `/api/soar/playbooks` | List all automation playbooks |
| GET | `/api/soar/playbooks/{playbook_id}` | Get a specific playbook |
| POST | `/api/soar/playbooks/{playbook_id}/execute` | Manually trigger a playbook |
| POST | `/api/soar/playbooks/{playbook_id}/toggle` | Enable/disable a playbook |
| POST | `/api/soar/process` | Process an event through all playbooks |
| GET | `/api/soar/stats` | SOAR engine statistics |
| POST | `/api/threat-intel/clear-cache` | Clear the enrichment cache |
| POST | `/api/threat-intel/configure` | Configure a threat intel API key |
| POST | `/api/threat-intel/enrich` | Enrich alert with threat intel |
| GET | `/api/threat-intel/enrich-domain/{domain}` | Enrich a domain |
| GET | `/api/threat-intel/enrich-ip/{ip}` | Enrich an IP address |
| POST | `/api/threat-intel/enrich-packet` | Enrich a packet with full threat intel |
| POST | `/api/threat-intel/lookup` | Look up IP reputation |
| GET | `/api/threat-intel/stats` | Threat intelligence engine stats |
| GET | `/api/widgets` | Get all dashboard widgets |
| POST | `/api/widgets` | Create a new dashboard widget |
| GET | `/api/widgets/presets` | Get available widget presets |
| GET | `/api/widgets/stats` | Widget manager statistics |
| DELETE | `/api/widgets/{widget_id}` | Delete a widget |
| PUT | `/api/widgets/{widget_id}` | Update a widget |
