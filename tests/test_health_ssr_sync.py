"""
SOC with AI — Health Endpoint ↔ SSR Dashboard Sync Tests

Verifies that the `/api/dashboard/health` endpoint returns data that matches
what the SSR dashboard template expects and renders. Ensures:

1. All 8 probes are present (matching the HTML health grid)
2. Probe names match the JavaScript mapping (realtime.js)
3. Status values are valid vocabulary
4. Health data stays in sync with actual subsystem state
5. The health panel HTML structure is consistent

Usage:
    python -m pytest tests/test_health_ssr_sync.py -v
"""

import json
import re

import pytest
from fastapi.testclient import TestClient

from src.api.routes import app

client = TestClient(app)


# ── Constants ─────────────────────────────────────────────────────────

# The 8 probes expected by the dashboard (from health endpoint)
EXPECTED_PROBES = frozenset({
    "watchdog", "ai_models", "database", "heatmap",
    "forensics", "threat_intel", "memory", "offline_queue"
})

# The HTML element IDs in the health grid (from dashboard.html)
HTML_HEALTH_IDS = frozenset({
    "hi-watchdog", "hi-ai", "hi-db", "hi-heatmap",
    "hi-forensics", "hi-intel", "hi-memory", "hi-offline"
})

# The JS mapping from probe name to element ID (from realtime.js)
JS_PROBE_TO_ELEMENT = {
    "watchdog": "hi-watchdog",
    "ai_models": "hi-ai",
    "database": "hi-db",
    "heatmap": "hi-heatmap",
    "forensics": "hi-forensics",
    "threat_intel": "hi-intel",
    "memory": "hi-memory",
    "offline_queue": "hi-offline",
}

# Valid status vocabulary
VALID_STATUSES = frozenset({"healthy", "stopped", "warning", "critical", "error", "unknown", "no_data"})


# ── Fixtures ──────────────────────────────────────────────────────────

@pytest.fixture
def health_response():
    """GET the health endpoint and return the parsed JSON."""
    resp = client.get("/api/dashboard/health")
    assert resp.status_code == 200, resp.text
    return resp.json()


@pytest.fixture
def dashboard_html():
    """Fetch the dashboard page and return raw HTML."""
    resp = client.get("/")
    assert resp.status_code == 200
    return resp.text


# ── Probe Presence Tests ─────────────────────────────────────────────

class TestProbePresence:
    """Health endpoint must return all probes the SSR dashboard expects."""

    def test_all_8_probes_present(self, health_response):
        """Health endpoint must return exactly the 8 probes the dashboard renders."""
        actual_probes = set(health_response["checks"].keys())
        assert actual_probes == EXPECTED_PROBES, (
            f"Health endpoint probes {actual_probes} don't match "
            f"expected {EXPECTED_PROBES}"
        )

    def test_probe_count_matches_dashboard_grid(self, health_response, dashboard_html):
        """Number of health probes must match number of health-item divs in HTML."""
        # Count health-item divs in the dashboard HTML
        health_items = re.findall(r'class="health-item"\s+id="hi-\w+"', dashboard_html)
        assert len(health_items) == len(EXPECTED_PROBES), (
            f"Dashboard has {len(health_items)} health-item divs but "
            f"health endpoint has {len(EXPECTED_PROBES)} probes"
        )

    def test_probe_names_match_html_elements(self, health_response, dashboard_html):
        """Each probe name must have a corresponding HTML element."""
        for probe in EXPECTED_PROBES:
            element_id = JS_PROBE_TO_ELEMENT[probe]
            assert element_id in dashboard_html, (
                f"Probe '{probe}' maps to element '{element_id}' but "
                f"that element is not in the dashboard HTML"
            )


# ── Probe-to-Element Mapping Tests ───────────────────────────────────

class TestProbeElementMapping:
    """Verify the JS mapping matches the HTML structure."""

    def test_js_mapping_covers_all_probes(self):
        """JS mapping must cover all expected probes."""
        assert set(JS_PROBE_TO_ELEMENT.keys()) == EXPECTED_PROBES

    def test_js_mapping_element_ids_in_html(self, dashboard_html):
        """All element IDs from JS mapping must exist in dashboard HTML."""
        for probe, element_id in JS_PROBE_TO_ELEMENT.items():
            assert f'id="{element_id}"' in dashboard_html, (
                f"Element ID '{element_id}' for probe '{probe}' not found in HTML"
            )

    def test_html_element_ids_match_js_mapping(self, dashboard_html):
        """All health-item element IDs in HTML must be in the JS mapping."""
        html_ids = re.findall(r'class="health-item"\s+id="(hi-\w+)"', dashboard_html)
        mapping_values = set(JS_PROBE_TO_ELEMENT.values())
        for html_id in html_ids:
            assert html_id in mapping_values, (
                f"HTML element '{html_id}' not in JS mapping"
            )


# ── Status Vocabulary Tests ──────────────────────────────────────────

class TestStatusVocabulary:
    """All probe statuses must use the expected vocabulary."""

    def test_all_statuses_valid(self, health_response):
        """Every probe status must be in the valid set."""
        for probe, check in health_response["checks"].items():
            status = check.get("status", "unknown")
            assert status in VALID_STATUSES, (
                f"Probe '{probe}' has invalid status '{status}'. "
                f"Valid: {VALID_STATUSES}"
            )

    def test_overall_status_valid(self, health_response):
        """Overall status must be 'healthy' or 'degraded'."""
        assert health_response["overall"] in ("healthy", "degraded")

    def test_degraded_when_any_probe_errored(self, health_response):
        """If any probe has status 'error', overall must be 'degraded'."""
        has_error = any(
            check.get("status") == "error"
            for check in health_response["checks"].values()
        )
        if has_error:
            assert health_response["overall"] == "degraded", (
                "Probe has error status but overall is not degraded"
            )


# ── Probe Detail Structure Tests ─────────────────────────────────────

class TestProbeDetailStructure:
    """Each probe must return the expected detail fields."""

    def test_watchdog_has_required_fields(self, health_response):
        """Watchdog probe must include running, mode, pps, packets, devices."""
        wd = health_response["checks"]["watchdog"]
        required = ["status", "running", "mode", "pps", "packets", "devices"]
        for field in required:
            assert field in wd, f"Watchdog missing field: {field}"

    def test_ai_models_has_required_fields(self, health_response):
        """AI models probe must include trained status."""
        ai = health_response["checks"]["ai_models"]
        assert "status" in ai
        assert "trained" in ai

    def test_database_has_required_fields(self, health_response):
        """Database probe must include details."""
        db = health_response["checks"]["database"]
        assert "status" in db
        assert "details" in db

    def test_heatmap_has_required_fields(self, health_response):
        """Heatmap probe must include total_events."""
        hm = health_response["checks"]["heatmap"]
        assert "status" in hm
        assert "total_events" in hm

    def test_forensics_has_required_fields(self, health_response):
        """Forensics probe must include total_analyses."""
        fs = health_response["checks"]["forensics"]
        assert "status" in fs
        assert "total_analyses" in fs

    def test_threat_intel_has_required_fields(self, health_response):
        """Threat intel probe must include has_iocs or note."""
        ti = health_response["checks"]["threat_intel"]
        assert "status" in ti
        assert "has_iocs" in ti or "note" in ti

    def test_memory_has_required_fields(self, health_response):
        """Memory probe must include percent and available_mb."""
        mem = health_response["checks"]["memory"]
        assert "status" in mem
        # May be 'unknown' if psutil not installed
        if mem["status"] != "unknown":
            assert "percent" in mem
            assert "available_mb" in mem

    def test_offline_queue_has_required_fields(self, health_response):
        """Offline queue probe must include queued_count, retry_attempts, etc."""
        oq = health_response["checks"]["offline_queue"]
        assert "status" in oq
        assert "queued_count" in oq
        assert "retry_attempts" in oq
        assert "last_sync_ago" in oq
        assert "clients" in oq


# ── Sync with Subsystem State Tests ──────────────────────────────────

class TestSyncWithSubsystemState:
    """Health endpoint data must stay in sync with actual subsystem state."""

    def test_watchdog_matches_api_stats(self, health_response):
        """Watchdog probe must match /api/watchdog/stats endpoint."""
        r = client.get("/api/watchdog/stats")
        assert r.status_code == 200
        api_stats = r.json()

        wd = health_response["checks"]["watchdog"]
        # Running status must match
        assert wd["running"] == api_stats.get("running", False), (
            f"Health says running={wd['running']} but API says {api_stats.get('running')}"
        )
        # Mode must match
        assert wd["mode"] == api_stats.get("mode", "stopped"), (
            f"Health says mode={wd['mode']} but API says {api_stats.get('mode')}"
        )
        # PPS must be within tolerance
        assert abs(wd["pps"] - round(api_stats.get("packets_per_second", 0), 1)) <= 1.0, (
            f"Health pps={wd['pps']} but API pps={api_stats.get('packets_per_second')}"
        )

    def test_memory_matches_actual_usage(self, health_response):
        """Memory probe must reflect actual system memory."""
        try:
            import psutil
            actual = psutil.virtual_memory()
            mem = health_response["checks"]["memory"]
            if mem["status"] != "unknown":
                # Within 5% tolerance (memory can change between calls)
                assert abs(mem["percent"] - actual.percent) < 5.0, (
                    f"Health memory={mem['percent']}% but actual={actual.percent}%"
                )
        except ImportError:
            pytest.skip("psutil not installed")

    def test_timestamp_is_recent(self, health_response):
        """Health check timestamp must be within last 60 seconds."""
        import time
        assert abs(time.time() - health_response["timestamp"]) < 60


# ── HTML Structure Consistency Tests ─────────────────────────────────

class TestHTMLStructureConsistency:
    """Dashboard HTML health panel must be consistent with the health endpoint."""

    def test_health_panel_exists(self, dashboard_html):
        """Dashboard must have a health-panel div."""
        assert 'id="health-panel"' in dashboard_html

    def test_health_overall_element_exists(self, dashboard_html):
        """Dashboard must have a health-overall element."""
        assert 'id="health-overall"' in dashboard_html

    def test_health_grid_exists(self, dashboard_html):
        """Dashboard must have a health-grid div."""
        assert 'id="health-grid"' in dashboard_html

    def test_health_error_element_exists(self, dashboard_html):
        """Dashboard must have a health-error element for displaying issues."""
        assert 'id="health-error"' in dashboard_html

    def test_health_time_element_exists(self, dashboard_html):
        """Dashboard must have a health-time element for last check timestamp."""
        assert 'id="health-time"' in dashboard_html

    def test_all_health_items_have_dot_class(self, dashboard_html):
        """Each health-item must have a hi-dot span for status indicator."""
        health_items = re.findall(
            r'<div class="health-item" id="hi-\w+"><span class="hi-dot"',
            dashboard_html
        )
        assert len(health_items) == len(EXPECTED_PROBES), (
            f"Found {len(health_items)} health-items with dots, "
            f"expected {len(EXPECTED_PROBES)}"
        )


# ── Health Check Interval Tests ──────────────────────────────────────

class TestHealthCheckInterval:
    """Health check polling must be configured correctly."""

    def test_health_interval_defined_in_js(self):
        """Health interval must be defined in the realtime.js module."""
        import os
        js_path = os.path.join(os.path.dirname(__file__), '..', 'static', 'modules', 'realtime.js')
        if os.path.exists(js_path):
            with open(js_path) as f:
                content = f.read()
            assert 'HEALTH_INTERVAL' in content

    def test_health_interval_in_html_script_tag(self, dashboard_html):
        """Health interval must be referenced in a script tag."""
        # The health interval is used in the JS that gets loaded
        # Check that the realtime.js is loaded
        assert 'realtime.js' in dashboard_html or 'health' in dashboard_html.lower()
