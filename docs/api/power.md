# Power Features & Forensics

> Advanced network forensics and power-user tooling.

**14 endpoints** | Source: OpenAPI schema | Generator: `scripts/generate_readme.py`

| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/api/power/feed/add` | Add a new IOC |
| GET | `/api/power/feed/iocs` | List all IOCs |
| POST | `/api/power/feed/lookup` | Look up an IOC |
| GET | `/api/power/feed/stats` | Get live feed statistics |
| GET | `/api/power/forensics/analyses` | List all analyses |
| POST | `/api/power/forensics/analyze` | Start forensic analysis |
| POST | `/api/power/forensics/collect` | Collect forensic evidence |
| GET | `/api/power/forensics/evidence` | List all evidence |
| GET | `/api/power/forensics/stats` | Get forensics statistics |
| GET | `/api/power/incidents` | List all incidents |
| POST | `/api/power/incidents/create` | Create a new incident |
| GET | `/api/power/incidents/sla` | Get SLA status |
| GET | `/api/power/incidents/stats` | Get incident statistics |
| POST | `/api/power/incidents/{incident_id}/status` | Update incident status |
