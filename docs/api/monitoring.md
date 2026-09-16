# Prometheus & Grafana

> Prometheus metrics and Grafana provisioning.

**5 endpoints** | Source: OpenAPI schema | Generator: `scripts/generate_readme.py`

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/monitoring/grafana/dashboards` | List available Grafana dashboards |
| GET | `/api/monitoring/grafana/provisioning` | Generate Grafana datasource provisioning |
| GET | `/api/monitoring/health/deep` | Deep health check with subsystem status |
| GET | `/api/monitoring/metrics` | Prometheus metrics endpoint |
| GET | `/api/monitoring/summary` | Monitoring summary for dashboard |
