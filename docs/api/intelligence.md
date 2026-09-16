# Threat Intelligence Feeds

> External intel feed configuration and synchronization.

**11 endpoints** | Source: OpenAPI schema | Generator: `scripts/generate_readme.py`

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/compliance/controls` | List compliance controls |
| POST | `/api/compliance/controls/{control_id}/update` | Update a compliance control status |
| GET | `/api/compliance/frameworks` | List available compliance frameworks |
| GET | `/api/compliance/report/{framework}` | Generate a compliance report |
| GET | `/api/compliance/stats` | Get overall compliance statistics |
| GET | `/api/compliance/summary` | Get compliance summaries for all frameworks |
| GET | `/api/threat-intel/actors` | List known threat actors |
| GET | `/api/threat-intel/feeds` | List threat intelligence feeds |
| POST | `/api/threat-intel/import` | Bulk import IOCs |
| GET | `/api/threat-intel/iocs` | List IOCs with filtering |
| POST | `/api/threat-intel/iocs` | Add an IOC to the database |
