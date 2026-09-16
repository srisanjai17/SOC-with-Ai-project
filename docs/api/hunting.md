# Threat Hunting & Playbooks

> Proactive hunting queries and SOAR playbook execution.

**8 endpoints** | Source: OpenAPI schema | Generator: `scripts/generate_readme.py`

| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/api/hunt/custom` | Execute a custom hunting query |
| POST | `/api/hunt/execute/{query_id}` | Execute a hunting query |
| GET | `/api/hunt/queries` | List saved hunting queries |
| GET | `/api/hunt/results` | Get recent hunt results |
| POST | `/api/hunt/seed` | Seed event store with demo data |
| GET | `/api/playbooks/executions` | Get recent playbook executions |
| GET | `/api/playbooks/stats` | Get playbook engine statistics |
| POST | `/api/playbooks/{playbook_id}/execute` | Execute a playbook |
