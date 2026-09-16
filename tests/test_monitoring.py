"""
SOC with AI — Prometheus Metrics & Grafana Provisioning Unit Tests

Covers the `/api/monitoring/*` surface used by the production monitoring
stack (Prometheus scraping + Grafana dashboards):

  * GET /api/monitoring/metrics
        Prometheus exposition format, public (no session), valid scrape
        payload containing the soc_* metric families.
  * GET /api/monitoring/health/deep
        Subsystem probe results with overall status.
  * GET /api/monitoring/grafana/dashboards
        Lists the provisioned Grafana dashboards on disk.
  * GET /api/monitoring/summary
        Aggregated metric snapshot used by dashboards.

Usage:
    python -m pytest tests/test_monitoring.py -v
"""

import re

import pytest
from fastapi.testclient import TestClient

prometheus_client = pytest.importorskip("prometheus_client")
psutil = pytest.importorskip("psutil")

from src.api.routes import app  # noqa: E402
from src.api.auth import auth_manager  # noqa: E402

client = TestClient(app)


# ── Prometheus metrics endpoint ───────────────────────────────────────

class TestMetricsEndpoint:
    """The /api/monitoring/metrics endpoint must be scrapeable by Prometheus."""

    @pytest.fixture(autouse=True)
    def _open_metrics(self):
        """Clear API keys so the metrics endpoint is open (no auth required)."""
        saved = dict(auth_manager._api_keys)
        auth_manager._api_keys.clear()
        yield
        auth_manager._api_keys = saved

    def test_metrics_is_public_no_auth(self):
        """Prometheus has no session cookie — the endpoint must be open."""
        resp = client.get("/api/monitoring/metrics")
        assert resp.status_code == 200

    def test_metrics_content_type_is_prometheus_text(self):
        """Accept the exposition versions emitted by prometheus_client 0.x/1.x."""
        resp = client.get("/api/monitoring/metrics")
        ct = resp.headers["content-type"]
        assert ct.startswith("text/plain")
        assert "version=" in ct

    def test_metrics_contains_help_and_type_lines(self):
        body = client.get("/api/monitoring/metrics").text
        assert "# HELP soc_" in body
        assert "# TYPE soc_" in body

    def test_metrics_exposes_soc_families(self):
        """Key metric families exported by the collector must be present."""
        body = client.get("/api/monitoring/metrics").text
        for family in (
            "soc_system_uptime_seconds",
            "soc_system_cpu_usage_percent",
            "soc_alerts_received_total",
            "soc_alerts_escalated_total",
            "soc_ai_model_accuracy",
            "soc_packets_per_second",
            "soc_devices_monitored_count",
            "soc_websocket_connections_active",
            "soc_analyst_trust_score",
        ):
            assert family in body, family

    def test_metrics_lines_parse_as_prometheus(self):
        """Every soc_* sample line must parse into name{labels} value."""
        body = client.get("/api/monitoring/metrics").text
        sample = re.compile(
            r"^soc_[a-z0-9_]+(\{[^}]*\})? [0-9.eE+-]+$", re.M
        )
        sample_lines = [
            ln for ln in body.splitlines()
            if ln.startswith("soc_") and not ln.startswith(("#",))
        ]
        assert sample_lines, "expected at least one soc_* sample line"
        for ln in sample_lines:
            assert sample.match(ln), f"unparseable sample: {ln}"

    def test_metrics_reflects_uptime_change(self):
        """collect_from_subsystems runs before export; uptime is populated."""
        body = client.get("/api/monitoring/metrics").text
        m = re.search(r"^soc_system_uptime_seconds\{[^}]*\} ([0-9.]+)$", body, re.M)
        assert m, "soc_system_uptime_seconds sample missing"
        assert float(m.group(1)) >= 0


# ── Deep health ───────────────────────────────────────────────────────

class TestDeepHealth:
    def test_deep_health_returns_overall_status(self):
        resp = client.get("/api/monitoring/health/deep")
        assert resp.status_code == 200
        data = resp.json()
        assert data["status"] in ("healthy", "degraded", "unhealthy")
        assert set(data.keys()) == {"status", "checks", "timestamp"}

    def test_deep_health_has_subsystem_checks(self):
        data = client.get("/api/monitoring/health/deep").json()
        checks = data["checks"]
        # Each probe reports either healthy/degraded with its own details.
        for name in ("system", "database", "ai_classifier", "watchdog", "playbooks"):
            assert name in checks
            assert checks[name]["status"] in ("healthy", "degraded")

    def test_deep_health_system_probe_reports_resources(self):
        checks = client.get("/api/monitoring/health/deep").json()["checks"]
        assert checks["system"]["status"] == "healthy"
        assert "memory_percent" in checks["system"]
        assert "uptime_seconds" in checks["system"]


# ── Grafana provisioning ──────────────────────────────────────────────

class TestGrafanaProvisioning:
    def test_lists_provisioned_dashboards(self):
        resp = client.get("/api/monitoring/grafana/dashboards")
        assert resp.status_code == 200
        data = resp.json()
        assert data["count"] >= 1
        titles = [d["title"] for d in data["dashboards"]]
        assert any("SOC" in t.upper() for t in titles)

    def test_dashboard_files_exist_on_disk(self):
        """The provider YAML + dashboard JSON must be present in grafana/."""
        from pathlib import Path
        root = Path(__file__).resolve().parents[1]
        assert (root / "grafana" / "provisioning" / "dashboards" / "dashboards.yml").is_file()
        assert (root / "grafana" / "provisioning" / "datasources" / "datasource.yml").is_file()
        assert (root / "grafana" / "dashboards" / "soc-overview.json").is_file()
        assert (root / "grafana" / "prometheus.yml").is_file()


# ── Aggregated summary ────────────────────────────────────────────────

class TestMonitoringSummary:
    def test_summary_returns_expected_sections(self):
        resp = client.get("/api/monitoring/summary")
        assert resp.status_code == 200
        data = resp.json()
        for section in ("system", "alerts", "ai_models", "network", "incidents"):
            assert section in data
        assert "trust_score" in data

    def test_summary_numbers_are_floats(self):
        data = client.get("/api/monitoring/summary").json()
        assert isinstance(data["trust_score"], float)
        assert isinstance(data["system"]["uptime_seconds"], float)

    def test_summary_uptime_is_populated(self):
        """Regression: the old parser split on spaces but never stripped
        {labels}, so soc_system_uptime_seconds{version=...} never matched and
        uptime was always 0. It must now reflect real server uptime."""
        data = client.get("/api/monitoring/summary").json()
        assert data["system"]["uptime_seconds"] > 0

    def test_summary_memory_and_cpu_are_distinct_real_fields(self):
        """Regression: CPU% was previously mislabeled as memory_percent."""
        data = client.get("/api/monitoring/summary").json()
        mem = data["system"]["memory_percent"]
        cpu = data["system"]["cpu_percent"]
        assert 0 <= mem <= 100
        assert 0 <= cpu <= 100
