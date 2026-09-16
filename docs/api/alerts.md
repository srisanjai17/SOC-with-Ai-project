# Alert Triage, Chat & Feedback

> AI triage pipeline, chatbot, analyst feedback loop and triage statistics.

**44 endpoints** | Source: OpenAPI schema | Generator: `scripts/generate_readme.py`

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/analytics` | Analytics placeholder for dashboard usage tracking |
| GET | `/api/audit/evidence` | Generate audit evidence package |
| GET | `/api/automation` | Get automation engine metrics |
| GET | `/api/automation/trigger` | Run automation evaluation on current alerts |
| GET | `/api/baseline` | Get baseline SOC metrics |
| POST | `/api/chat` | Ask the SOC chatbot a question |
| GET | `/api/chat/suggestions` | Get suggested chat queries |
| GET | `/api/csrf-token` | Get CSRF token for form submissions |
| GET | `/api/evaluation` | Get model evaluation metrics |
| GET | `/api/evaluation/report` | Generate evaluation report |
| GET | `/api/evaluation/summary` | Get full evaluation summary |
| POST | `/api/feedback` | Submit analyst feedback |
| GET | `/api/feedback-metrics` | Get feedback accuracy metrics |
| GET | `/api/feedback/history` | Get recent feedback records |
| POST | `/api/feedback/standalone` | Record feedback without requiring prior triage |
| GET | `/api/fp-reduction` | Get false positive reduction metrics |
| GET | `/api/incidents` | List all incidents |
| GET | `/api/incidents/active` | List active incidents |
| GET | `/api/incidents/metrics` | Incident metrics and SLA status |
| GET | `/api/incidents/playbooks/available` | List containment playbooks |
| GET | `/api/incidents/sla/check` | Check SLA and auto-escalate |
| GET | `/api/incidents/timeline` | Get incident timeline with containment steps |
| GET | `/api/incidents/{incident_id}` | Get incident details |
| POST | `/api/incidents/{incident_id}/close` | Close an incident |
| POST | `/api/incidents/{incident_id}/escalate` | Escalate an incident |
| POST | `/api/incidents/{incident_id}/resolve` | Resolve an incident |
| GET | `/api/incidents/{incident_id}/timeline` | Get detailed timeline for a single incident |
| GET | `/api/integrations` | Check integration adapter health |
| GET | `/api/report` | Generate AI incident report |
| GET | `/api/report/ai` | Generate AI incident report |
| POST | `/api/search` | Full-text search across all data |
| GET | `/api/search/stats` | Search engine statistics |
| GET | `/api/stats` | Get triage statistics |
| GET | `/api/time-savings` | Get analyst time savings metrics |
| POST | `/api/triage` | Submit alerts for triage |
| POST | `/api/triage-dataset` | Ingest and triage a public SOC dataset |
| GET | `/api/trust` | Get trust score and analyst agreement metrics |
| GET | `/api/trust/audit-log` | Get explanation audit log |
| GET | `/api/trust/how-it-works` | Get explainability pipeline documentation |
| GET | `/api/workflows` | List all workflow playbooks |
| GET | `/api/workflows/executions` | List workflow executions |
| GET | `/api/workflows/match` | Find matching workflow for severity/category |
| GET | `/api/workflows/stats` | Workflow engine statistics |
| POST | `/api/workflows/trigger` | Trigger a workflow for an incident |
