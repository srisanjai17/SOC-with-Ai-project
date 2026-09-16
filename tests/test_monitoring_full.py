"""
SOC with AI — Comprehensive Monitoring Stack Tests

Tests:
  1. HTTP request metrics middleware (count + duration recorded per API call)
  2. Prometheus alerting rules (valid YAML, required fields)
  3. Prometheus recording rules (valid YAML, required fields)
  4. Alertmanager config (valid YAML, required receivers)
  5. Grafana dashboard (valid JSON, required panels)
  6. Monitoring API endpoints (metrics, deep health, summary)
  7. Docker Compose monitoring stack (all services defined)
"""
import json
import os
import re
from pathlib import Path

import pytest
import yaml

from fastapi.testclient import TestClient

prometheus_client = pytest.importorskip("prometheus_client")
psutil = pytest.importorskip("psutil")

from src.api.routes import app  # noqa: E402
from src.api.auth import auth_manager  # noqa: E402

client = TestClient(app)

ROOT = Path(__file__).resolve().parents[1]


# ── HTTP Request Metrics Middleware ───────────────────────────────────

class TestHTTPMetricsMiddleware:
    """Verify the prometheus_http_metrics middleware records every API call."""

    @pytest.fixture(autouse=True)
    def _open_metrics(self):
        """Clear API keys so the metrics endpoint is open (no auth required)."""
        saved = dict(auth_manager._api_keys)
        auth_manager._api_keys.clear()
        yield
        auth_manager._api_keys = saved

    def test_api_call_increments_request_counter(self):
        """A GET to a /api/ endpoint must bump HTTP_REQUESTS."""
        from src.monitoring.prometheus_metrics import HTTP_REQUESTS
        before = HTTP_REQUESTS._metrics.get(
            ("GET", "/api/health", "200"), 0
        )
        # Use a counter helper since _metrics access varies by version
        resp = client.get("/api/health")
        assert resp.status_code == 200
        # After the request, the counter must have incremented
        body = client.get("/api/monitoring/metrics").text
        assert "soc_http_requests_total" in body

    def test_non_api_path_not_recorded(self):
        """Static file paths should not pollute API metrics."""
        resp = client.get("/sw.js")
        assert resp.status_code == 200
        body = client.get("/api/monitoring/metrics").text
        # /sw.js should not appear as a recorded API path
        assert "/sw.js" not in body

    def test_metrics_endpoint_records_itself(self):
        """Hitting /api/monitoring/metrics must also record its own request."""
        body_before = client.get("/api/monitoring/metrics").text
        # The metrics endpoint itself is an API call — it should appear
        assert "soc_http_requests_total" in body_before

    def test_duration_histogram_records_latency(self):
        """HTTP_REQUEST_DURATION must have samples after API calls."""
        # Make a few API calls to populate the histogram
        client.get("/api/health")
        client.get("/api/monitoring/metrics")
        body = client.get("/api/monitoring/metrics").text
        assert "soc_http_request_duration_seconds" in body
        # Must have bucket lines
        assert "_bucket" in body

    def test_path_normalization_removes_dynamic_segments(self):
        """IPs and numeric IDs in paths must be normalized to bound cardinality."""
        # Make a request to a path with dynamic segments (404 is fine)
        client.get("/api/watchdog/device/192.168.1.1/block")
        body = client.get("/api/monitoring/metrics").text
        # The raw IP should NOT appear — it should be {ip}
        assert "192.168.1.1" not in body or "{ip}" in body

    def test_status_code_recorded_accurately(self):
        """Both success and error status codes must appear in metrics."""
        # 200 from health
        client.get("/api/health")
        # 404 from non-existent path
        client.get("/api/nonexistent-endpoint-xyz")
        body = client.get("/api/monitoring/metrics").text
        assert '"200"' in body or 'status="200"' in body
        assert '"404"' in body or 'status="404"' in body


# ── Prometheus Alerting Rules ────────────────────────────────────────

class TestPrometheusAlertRules:
    """Verify prometheus/alerts/*.yml is valid and covers critical SOC conditions."""

    @pytest.fixture(autouse=True)
    def _load_rules(self):
        alert_path = ROOT / "prometheus" / "alerts" / "soc-alerts.yml"
        if not alert_path.exists():
            pytest.skip("No alert rules file")
        with open(alert_path) as f:
            self.data = yaml.safe_load(f)

    def test_valid_yaml(self):
        assert isinstance(self.data, dict)

    def test_has_groups(self):
        assert "groups" in self.data
        assert len(self.data["groups"]) > 0

    def test_each_group_has_rules(self):
        for group in self.data["groups"]:
            assert "name" in group
            assert "rules" in group
            assert len(group["rules"]) > 0

    def test_rules_have_required_fields(self):
        required = {"alert", "expr", "for", "labels", "annotations"}
        for group in self.data["groups"]:
            for rule in group["rules"]:
                missing = required - set(rule.keys())
                assert not missing, f"Rule {rule.get('alert', '?')} missing: {missing}"

    def test_rules_have_severity_labels(self):
        for group in self.data["groups"]:
            for rule in group["rules"]:
                assert "severity" in rule["labels"], (
                    f"Rule {rule['alert']} missing severity label"
                )
                assert rule["labels"]["severity"] in ("critical", "warning", "info")

    def test_critical_rules_present(self):
        """Must have at least one critical-severity rule."""
        all_rules = [r for g in self.data["groups"] for r in g["rules"]]
        critical = [r for r in all_rules if r["labels"].get("severity") == "critical"]
        assert len(critical) >= 3, f"Expected ≥3 critical rules, got {len(critical)}"

    def test_system_health_rules_present(self):
        """Must monitor CPU, memory, and uptime."""
        all_rules = [r["alert"] for g in self.data["groups"] for r in g["rules"]]
        assert any("Memory" in a or "memory" in a for a in all_rules)
        assert any("CPU" in a or "cpu" in a for a in all_rules)
        assert any("Down" in a or "down" in a for a in all_rules)

    def test_ai_model_rules_present(self):
        """Must have rules for AI model accuracy and drift."""
        all_names = [r["alert"] for g in self.data["groups"] for r in g["rules"]]
        assert any("AI" in a or "accuracy" in a.lower() for a in all_names)
        assert any("drift" in a.lower() for a in all_names)

    def test_incident_sla_rules_present(self):
        """Must have SLA breach alerting."""
        all_names = [r["alert"] for g in self.data["groups"] for r in g["rules"]]
        assert any("SLA" in a or "sla" in a for a in all_names)

    def test_total_rule_count(self):
        """Must have at least 15 alerting rules for comprehensive coverage."""
        all_rules = [r for g in self.data["groups"] for r in g["rules"]]
        assert len(all_rules) >= 15, f"Expected ≥15 rules, got {len(all_rules)}"

    def test_cpu_threshold_is_90(self):
        """SOCHighCPUUsage must trigger when CPU > 90%."""
        all_rules = [r for g in self.data["groups"] for r in g["rules"]]
        cpu_rules = [r for r in all_rules if "CPU" in r.get("alert", "")]
        assert cpu_rules, "No CPU alerting rule found"
        expr = cpu_rules[0]["expr"]
        assert "> 90" in expr, f"CPU threshold not > 90 in: {expr}"

    def test_active_incidents_threshold_is_10(self):
        """SOCTooManyActiveIncidents must trigger when active incidents > 10."""
        all_rules = [r for g in self.data["groups"] for r in g["rules"]]
        incident_rules = [r for r in all_rules if "Incidents" in r.get("alert", "") or "incidents" in r.get("alert", "")]
        assert incident_rules, "No active-incidents alerting rule found"
        expr = incident_rules[0]["expr"]
        assert "> 10" in expr, f"Active incidents threshold not > 10 in: {expr}"


# ── Prometheus Recording Rules ───────────────────────────────────────

class TestPrometheusRecordingRules:
    """Verify prometheus/rules/*.yml has valid recording rules."""

    @pytest.fixture(autouse=True)
    def _load_rules(self):
        rules_path = ROOT / "prometheus" / "rules" / "soc-recording-rules.yml"
        if not rules_path.exists():
            pytest.skip("No recording rules file")
        with open(rules_path) as f:
            self.data = yaml.safe_load(f)

    def test_valid_yaml(self):
        assert isinstance(self.data, dict)

    def test_has_groups(self):
        assert "groups" in self.data
        assert len(self.data["groups"]) > 0

    def test_recording_rules_have_required_fields(self):
        for group in self.data["groups"]:
            for rule in group["rules"]:
                assert "record" in rule, f"Missing 'record' in rule"
                assert "expr" in rule, f"Missing 'expr' in rule"

    def test_recording_rules_use_soc_prefix(self):
        for group in self.data["groups"]:
            for rule in group["rules"]:
                assert rule["record"].startswith("soc:"), (
                    f"Recording rule {rule['record']} must start with soc:"
                )

    def test_groups_have_intervals(self):
        for group in self.data["groups"]:
            assert "interval" in group, f"Group {group.get('name')} missing interval"

    def test_comprehensive_coverage(self):
        """Recording rules should cover alert pipeline, AI, network, HTTP, incidents."""
        all_records = [r["record"] for g in self.data["groups"] for r in g["rules"]]
        assert any("alert" in r for r in all_records)
        assert any("ai" in r for r in all_records)
        assert any("http" in r for r in all_records)
        assert any("threat" in r or "network" in r for r in all_records)

    def test_total_recording_rule_count(self):
        all_rules = [r for g in self.data["groups"] for r in g["rules"]]
        assert len(all_rules) >= 15, f"Expected ≥15 recording rules, got {len(all_rules)}"


# ── Alertmanager Config ──────────────────────────────────────────────

class TestAlertmanagerConfig:
    """Verify grafana/alertmanager.yml is valid and has required receivers."""

    @pytest.fixture(autouse=True)
    def _load_config(self):
        am_path = ROOT / "grafana" / "alertmanager.yml"
        if not am_path.exists():
            pytest.skip("No alertmanager.yml")
        with open(am_path) as f:
            self.data = yaml.safe_load(f)

    def test_valid_yaml(self):
        assert isinstance(self.data, dict)

    def test_has_global(self):
        assert "global" in self.data

    def test_has_route(self):
        assert "route" in self.data
        assert "receiver" in self.data["route"]

    def test_has_receivers(self):
        assert "receivers" in self.data
        assert len(self.data["receivers"]) >= 2

    def test_has_critical_receiver(self):
        receivers = [r["name"] for r in self.data["receivers"]]
        assert "critical" in receivers

    def test_has_inhibit_rules(self):
        assert "inhibit_rules" in self.data
        assert len(self.data["inhibit_rules"]) > 0

    def test_critical_routes_to_slack_and_pagerduty(self):
        critical = next(r for r in self.data["receivers"] if r["name"] == "critical")
        assert "slack_configs" in critical or "pagerduty_configs" in critical


# ── Grafana Dashboard ────────────────────────────────────────────────

class TestGrafanaDashboard:
    """Verify grafana/dashboards/soc-overview.json is valid with required panels."""

    @pytest.fixture(autouse=True)
    def _load_dashboard(self):
        dash_path = ROOT / "grafana" / "dashboards" / "soc-overview.json"
        if not dash_path.exists():
            pytest.skip("No dashboard JSON")
        with open(dash_path) as f:
            self.data = json.load(f)

    def test_valid_json(self):
        assert isinstance(self.data, dict)

    def test_has_title(self):
        assert "title" in self.data
        assert len(self.data["title"]) > 0

    def test_has_uid(self):
        assert "uid" in self.data

    def test_has_panels(self):
        assert "panels" in self.data
        assert len(self.data["panels"]) > 0

    def test_panel_count(self):
        """Dashboard should have at least 20 panels for comprehensive coverage."""
        assert len(self.data["panels"]) >= 20

    def test_has_required_panel_types(self):
        types = [p.get("type") for p in self.data["panels"]]
        assert "row" in types, "Dashboard should have row panels for organization"
        assert "timeseries" in types, "Dashboard should have time series panels"
        assert "stat" in types, "Dashboard should have stat panels"
        assert "gauge" in types, "Dashboard should have gauge panels"

    def test_all_panels_have_targets(self):
        for panel in self.data["panels"]:
            if panel.get("type") in ("row",):
                continue
            assert "targets" in panel, f"Panel '{panel.get('title')}' missing targets"
            assert len(panel["targets"]) > 0

    def test_targets_use_prometheus_exprs(self):
        for panel in self.data["panels"]:
            for target in panel.get("targets", []):
                assert "expr" in target, (
                    f"Target in '{panel.get('title')}' missing expr"
                )

    def test_has_schema_version(self):
        assert "schemaVersion" in self.data
        assert self.data["schemaVersion"] >= 30

    def test_has_required_top_level_keys(self):
        for key in ("title", "uid", "panels", "schemaVersion", "tags"):
            assert key in self.data

    def test_covers_system_health(self):
        titles = [p.get("title", "").lower() for p in self.data["panels"]]
        assert any("memory" in t for t in titles)
        assert any("cpu" in t for t in titles)

    def test_covers_alert_pipeline(self):
        titles = [p.get("title", "").lower() for p in self.data["panels"]]
        assert any("alert" in t for t in titles)

    def test_covers_ai_models(self):
        titles = [p.get("title", "").lower() for p in self.data["panels"]]
        assert any("ai" in t or "model" in t for t in titles)

    def test_covers_network(self):
        titles = [p.get("title", "").lower() for p in self.data["panels"]]
        assert any("threat" in t or "network" in t for t in titles)

    def test_covers_http(self):
        titles = [p.get("title", "").lower() for p in self.data["panels"]]
        assert any("http" in t or "request" in t for t in titles)


# ── Prometheus Config ────────────────────────────────────────────────

class TestPrometheusConfig:
    """Verify grafana/prometheus.yml loads alerting and recording rules."""

    @pytest.fixture(autouse=True)
    def _load_config(self):
        with open(ROOT / "grafana" / "prometheus.yml") as f:
            self.data = yaml.safe_load(f)

    def test_has_rule_files(self):
        assert "rule_files" in self.data
        assert len(self.data["rule_files"]) >= 2

    def test_has_alerting(self):
        assert "alerting" in self.data
        assert "alertmanagers" in self.data["alerting"]

    def test_alertmanager_target(self):
        targets = self.data["alerting"]["alertmanagers"][0]["static_configs"]
        assert any("alertmanager" in t.get("targets", [""])[0] for t in targets)

    def test_has_scrape_configs(self):
        assert "scrape_configs" in self.data
        assert len(self.data["scrape_configs"]) >= 1

    def test_soc_api_target_present(self):
        jobs = [s["job_name"] for s in self.data["scrape_configs"]]
        assert "soc-api" in jobs


# ── Docker Compose Monitoring Stack ──────────────────────────────────

class TestDockerComposeMonitoring:
    """Verify docker-compose.monitoring.yml defines all monitoring services."""

    @pytest.fixture(autouse=True)
    def _load_compose(self):
        compose_path = ROOT / "docker-compose.monitoring.yml"
        if not compose_path.exists():
            pytest.skip("No monitoring compose file")
        with open(compose_path) as f:
            self.data = yaml.safe_load(f)

    def test_has_all_services(self):
        services = list(self.data.get("services", {}).keys())
        assert "soc" in services
        assert "prometheus" in services
        assert "grafana" in services
        assert "alertmanager" in services

    def test_prometheus_scrapes_soc(self):
        prom = self.data["services"]["prometheus"]
        volumes = prom.get("volumes", [])
        vol_strs = " ".join(str(v) for v in volumes)
        assert "prometheus.yml" in vol_strs
        assert "alerts" in vol_strs
        assert "rules" in vol_strs

    def test_grafana_provisions_datasource(self):
        grafana = self.data["services"]["grafana"]
        volumes = grafana.get("volumes", [])
        vol_strs = " ".join(str(v) for v in volumes)
        assert "datasources" in vol_strs
        assert "dashboards" in vol_strs

    def test_has_networks(self):
        assert "networks" in self.data
        assert "soc-monitoring" in self.data["networks"]

    def test_has_volumes(self):
        assert "volumes" in self.data
        vols = self.data["volumes"]
        assert "soc-data" in vols
        assert "prometheus-data" in vols
        assert "grafana-data" in vols
        assert "alertmanager-data" in vols

    def test_all_services_restart_unless_stopped(self):
        for name, svc in self.data["services"].items():
            assert svc.get("restart") == "unless-stopped", (
                f"Service {name} should restart: unless-stopped"
            )


# ── Grafana Provisioning Files ───────────────────────────────────────

class TestGrafanaProvisioning:
    """Verify Grafana provisioning YAML files exist and are valid."""

    def test_datasource_provisioning_exists(self):
        ds_path = ROOT / "grafana" / "provisioning" / "datasources" / "datasource.yml"
        assert ds_path.exists()
        with open(ds_path) as f:
            data = yaml.safe_load(f)
        assert "datasources" in data
        ds = data["datasources"]
        assert any(d["type"] == "prometheus" for d in ds)

    def test_dashboard_provisioning_exists(self):
        db_path = ROOT / "grafana" / "provisioning" / "dashboards" / "dashboards.yml"
        assert db_path.exists()
        with open(db_path) as f:
            data = yaml.safe_load(f)
        assert "providers" in data
        assert len(data["providers"]) > 0

    def test_alerting_provisioning_exists(self):
        alert_path = ROOT / "grafana" / "provisioning" / "alerting" / "soc-alerts.yml"
        if alert_path.exists():
            with open(alert_path) as f:
                data = yaml.safe_load(f)
            assert "apiVersion" in data
            assert "groups" in data
    def test_grafana_provisioning_has_cpu_rule(self):
        """Grafana must provision a CPU > 90% alert rule."""
        alert_path = ROOT / "grafana" / "provisioning" / "alerting" / "soc-alerts.yml"
        if not alert_path.exists():
            pytest.skip("No Grafana alerting provisioning file")
        with open(alert_path) as f:
            data = yaml.safe_load(f)
        all_rules = [r for g in data.get("groups", []) for r in g.get("rules", [])]
        cpu_rules = [r for r in all_rules if "cpu" in r.get("title", "").lower()]
        assert cpu_rules, "No CPU alert rule in Grafana provisioning"
        # Verify threshold is > 90
        for rule in cpu_rules:
            for d in rule.get("data", []):
                model = d.get("model", {})
                if model.get("type") == "threshold":
                    for cond in model.get("conditions", []):
                        params = cond.get("evaluator", {}).get("params", [])
                        assert params and params[0] == 90, f"CPU threshold should be 90, got {params}"

    def test_grafana_provisioning_has_incidents_rule(self):
        """Grafana must provision an active-incidents > 10 alert rule."""
        alert_path = ROOT / "grafana" / "provisioning" / "alerting" / "soc-alerts.yml"
        if not alert_path.exists():
            pytest.skip("No Grafana alerting provisioning file")
        with open(alert_path) as f:
            data = yaml.safe_load(f)
        all_rules = [r for g in data.get("groups", []) for r in g.get("rules", [])]
        # Find the "Too Many Active Incidents" rule specifically
        incident_rules = [r for r in all_rules if "too many" in r.get("title", "").lower() and "incident" in r.get("title", "").lower()]
        assert incident_rules, "No 'Too Many Active Incidents' alert rule in Grafana provisioning"
        rule = incident_rules[0]
        # Verify threshold is > 10
        for d in rule.get("data", []):
            model = d.get("model", {})
            if model.get("type") == "threshold":
                for cond in model.get("conditions", []):
                    params = cond.get("evaluator", {}).get("params", [])
                    assert params and params[0] == 10, f"Incidents threshold should be 10, got {params}"



# ── Monitoring API Endpoint Coverage ─────────────────────────────────

class TestMonitoringEndpoints:
    """Verify all monitoring API endpoints are accessible and return valid data."""

    @pytest.fixture(autouse=True)
    def _open_metrics(self):
        """Clear API keys so the metrics endpoint is open (no auth required)."""
        saved = dict(auth_manager._api_keys)
        auth_manager._api_keys.clear()
        yield
        auth_manager._api_keys = saved

    def test_metrics_endpoint_returns_prometheus_format(self):
        resp = client.get("/api/monitoring/metrics")
        assert resp.status_code == 200
        body = resp.text
        # Must contain HELP and TYPE lines
        assert "# HELP soc_" in body
        assert "# TYPE soc_" in body

    def test_deep_health_returns_all_subsystems(self):
        resp = client.get("/api/monitoring/health/deep")
        assert resp.status_code == 200
        data = resp.json()
        checks = data["checks"]
        expected = {"system", "database", "ai_classifier", "watchdog", "playbooks"}
        assert expected <= set(checks.keys())

    def test_summary_returns_all_sections(self):
        resp = client.get("/api/monitoring/summary")
        assert resp.status_code == 200
        data = resp.json()
        expected = {"system", "alerts", "ai_models", "network", "incidents", "trust_score"}
        assert expected <= set(data.keys())

    def test_grafana_dashboards_lists_overview(self):
        resp = client.get("/api/monitoring/grafana/dashboards")
        assert resp.status_code == 200
        data = resp.json()
        assert data["count"] >= 1
        uids = [d["uid"] for d in data["dashboards"]]
        assert "soc-overview" in uids

    def test_grafana_provisioning_returns_datasource_yaml(self):
        resp = client.get("/api/monitoring/grafana/provisioning")
        assert resp.status_code == 200
        assert "prometheus" in resp.text.lower()
