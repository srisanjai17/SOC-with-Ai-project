# Reports, Compliance & Audit

> SOC report generation, scheduling, compliance frameworks and the audit trail.

**35 endpoints** | Source: OpenAPI schema | Generator: `scripts/generate_readme.py`

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/analytics/heatmap` | Get hourly alert volume heatmap |
| GET | `/api/analytics/metrics` | Get operational metrics (MTTR, FP rate, SLA) |
| GET | `/api/analytics/trends` | Get daily trend data for charts |
| GET | `/api/audit` | Query audit log entries |
| GET | `/api/audit/compliance` | Generate compliance report |
| GET | `/api/audit/stats` | Get audit statistics |
| GET | `/api/ingest/formats` | Supported log formats |
| POST | `/api/ingest/parse` | Parse network logs from Zeek/Suricata/CSV |
| POST | `/api/ingest/sample` | Generate and parse sample logs |
| GET | `/api/reports` | List generated reports |
| POST | `/api/reports` | Generate an incident report |
| GET | `/api/reports/executive/summary` | Generate executive summary |
| GET | `/api/reports/{report_id}` | Get a specific report |
| GET | `/api/reports/{report_id}/markdown` | Get report as Markdown |
| POST | `/api/scheduler/configure` | Configure a report schedule |
| POST | `/api/scheduler/email` | Configure email SMTP settings |
| POST | `/api/scheduler/recipients` | Add a recipient to a report schedule |
| POST | `/api/scheduler/recipients/remove` | Remove a recipient |
| POST | `/api/scheduler/run/{report_type}` | Manually trigger a scheduled report now |
| GET | `/api/scheduler/schedule/{report_type}` | Get a specific schedule |
| GET | `/api/scheduler/schedules` | List all report schedules |
| POST | `/api/scheduler/start` | Start the report scheduler |
| GET | `/api/scheduler/status` | Get report scheduler status |
| POST | `/api/scheduler/stop` | Stop the report scheduler |
| GET | `/api/soc-reports/compare` | Compare two most recent reports and show deltas |
| POST | `/api/soc-reports/compare` | Compare two specific reports by ID |
| GET | `/api/soc-reports/compare/html` | Compare two reports and return HTML |
| GET | `/api/soc-reports/generate` | Quick generate a SOC report via GET |
| POST | `/api/soc-reports/generate` | Generate a comprehensive SOC status report |
| GET | `/api/soc-reports/history` | List previously generated SOC reports |
| GET | `/api/soc-reports/html` | Generate and return a SOC report as HTML |
| GET | `/api/soc-reports/pdf/quick` | Generate and download a quick PDF report |
| GET | `/api/soc-reports/{report_id}` | Get a specific SOC report by ID |
| GET | `/api/soc-reports/{report_id}/html` | Get a specific SOC report as HTML |
| GET | `/api/soc-reports/{report_id}/pdf` | Download a specific SOC report as PDF |
