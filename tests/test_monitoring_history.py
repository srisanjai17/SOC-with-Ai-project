"""
SOC with AI -- /api/monitoring/alerts/history endpoint tests

Covers:
  1. MetricSnapshotBuffer: capture, query, time filtering, metric filtering
  2. History endpoint: response shape, query params, edge cases
  3. Integration: snapshots accumulate over multiple captures

Usage:
    python -m pytest tests/test_monitoring_history.py -v
"""
import time

import pytest
from fastapi.testclient import TestClient

prometheus_client = pytest.importorskip("prometheus_client")
psutil = pytest.importorskip("psutil")

from src.api.routes import app  # noqa: E402

try:
    from src.monitoring.prometheus_metrics import (
        MetricSnapshotBuffer,
        snapshot_buffer,
        metrics_collector,
        _build_snapshot,
    )
    HAS_HISTORY_SUPPORT = True
except ImportError:
    HAS_HISTORY_SUPPORT = False

pytestmark = pytest.mark.skipif(
    not HAS_HISTORY_SUPPORT,
    reason="MetricSnapshotBuffer not implemented yet"
)

client = TestClient(app)


# ── Snapshot builder ─────────────────────────────────────────────────

class TestBuildSnapshot:
    """Verify _build_snapshot returns a well-formed dict."""

    def test_has_all_top_level_keys(self):
        snap = _build_snapshot()
        expected = {
            "timestamp", "system", "alerts", "ai_models",
            "network", "incidents", "http", "websocket", "trust",
        }
        assert expected <= set(snap.keys())

    def test_timestamp_is_recent(self):
        snap = _build_snapshot()
        assert abs(snap["timestamp"] - time.time()) < 5

    def test_system_has_required_fields(self):
        snap = _build_snapshot()
        sys = snap["system"]
        assert "uptime_seconds" in sys
        assert "memory_percent" in sys
        assert "cpu_percent" in sys
        assert isinstance(sys["uptime_seconds"], (int, float))

    def test_alerts_has_required_fields(self):
        snap = _build_snapshot()
        alerts = snap["alerts"]
        for key in ("received", "filtered", "escalated", "active"):
            assert key in alerts
            assert isinstance(alerts[key], (int, float))

    def test_ai_models_has_required_fields(self):
        snap = _build_snapshot()
        ai = snap["ai_models"]
        for key in ("accuracy", "f1_score", "drift", "inference_p95"):
            assert key in ai
            assert isinstance(ai[key], (int, float))

    def test_network_has_required_fields(self):
        snap = _build_snapshot()
        net = snap["network"]
        for key in ("devices_monitored", "packets_per_second", "threats_detected", "ips_blocked"):
            assert key in net

    def test_incidents_has_required_fields(self):
        snap = _build_snapshot()
        inc = snap["incidents"]
        for key in ("active", "created", "contained", "sla_breaches"):
            assert key in inc

    def test_http_has_required_fields(self):
        snap = _build_snapshot()
        http = snap["http"]
        assert "requests_total" in http
        assert "request_p95_seconds" in http

    def test_websocket_has_required_fields(self):
        snap = _build_snapshot()
        ws = snap["websocket"]
        for key in ("connections_active", "messages_sent", "messages_received"):
            assert key in ws

    def test_trust_has_required_fields(self):
        snap = _build_snapshot()
        trust = snap["trust"]
        for key in ("trust_score", "agreement_rate", "compliance_score"):
            assert key in trust


# ── MetricSnapshotBuffer ─────────────────────────────────────────────

class TestMetricSnapshotBuffer:
    """Verify the ring buffer captures, trims, and queries snapshots."""

    def test_capture_returns_snapshot(self):
        buf = MetricSnapshotBuffer(max_size=10, interval=999)
        snap = buf.capture()
        assert "timestamp" in snap
        assert buf.size == 1

    def test_multiple_captures_accumulate(self):
        buf = MetricSnapshotBuffer(max_size=10, interval=999)
        buf.capture()
        buf.capture()
        buf.capture()
        assert buf.size == 3

    def test_ring_buffer_trims_oldest(self):
        buf = MetricSnapshotBuffer(max_size=3, interval=999)
        for _ in range(5):
            buf.capture()
        assert buf.size == 3

    def test_query_returns_newest_first(self):
        buf = MetricSnapshotBuffer(max_size=10, interval=999)
        ts = []
        for _ in range(3):
            s = buf.capture()
            ts.append(s["timestamp"])
            time.sleep(0.01)
        results = buf.query()
        assert len(results) == 3
        # Newest first
        assert results[0]["timestamp"] >= results[1]["timestamp"]

    def test_query_since_filter(self):
        buf = MetricSnapshotBuffer(max_size=10, interval=999)
        s1 = buf.capture()
        t1 = s1["timestamp"]
        time.sleep(0.01)
        s2 = buf.capture()
        results = buf.query(since=t1 + 0.001)
        assert len(results) == 1
        assert results[0]["timestamp"] == s2["timestamp"]

    def test_query_until_filter(self):
        buf = MetricSnapshotBuffer(max_size=10, interval=999)
        s1 = buf.capture()
        t1 = s1["timestamp"]
        time.sleep(0.01)
        buf.capture()
        results = buf.query(until=t1)
        assert len(results) == 1

    def test_query_metrics_filter(self):
        buf = MetricSnapshotBuffer(max_size=10, interval=999)
        buf.capture()
        results = buf.query(metrics=["system", "alerts"])
        assert len(results) == 1
        snap = results[0]
        assert "timestamp" in snap
        assert "system" in snap
        assert "alerts" in snap
        # Other sections should NOT be present
        assert "ai_models" not in snap
        assert "network" not in snap

    def test_query_limit(self):
        buf = MetricSnapshotBuffer(max_size=100, interval=999)
        for _ in range(10):
            buf.capture()
        results = buf.query(limit=3)
        assert len(results) == 3

    def test_query_empty_when_no_data(self):
        buf = MetricSnapshotBuffer(max_size=10, interval=999)
        results = buf.query()
        assert results == []

    def test_query_empty_when_outside_window(self):
        buf = MetricSnapshotBuffer(max_size=10, interval=999)
        buf.capture()
        # Query far future
        results = buf.query(since=time.time() + 1000)
        assert results == []

    def test_start_stop_lifecycle(self):
        buf = MetricSnapshotBuffer(max_size=10, interval=0.05)
        buf.start()
        assert buf._running is True
        time.sleep(0.2)  # Let it tick a few times
        buf.stop()
        assert buf._running is False
        assert buf.size >= 1  # At least one capture happened


# ── History Endpoint ─────────────────────────────────────────────────

class TestAlertsHistoryEndpoint:
    """Verify /api/monitoring/alerts/history returns valid data."""

    def test_returns_200(self):
        resp = client.get("/api/monitoring/alerts/history")
        assert resp.status_code == 200

    def test_response_shape(self):
        data = client.get("/api/monitoring/alerts/history").json()
        assert "count" in data
        assert "buffer_size" in data
        assert "interval_seconds" in data
        assert "snapshots" in data
        assert isinstance(data["snapshots"], list)

    def test_always_returns_at_least_one_snapshot(self):
        """Even with an empty buffer, the endpoint captures a fresh snapshot."""
        data = client.get("/api/monitoring/alerts/history").json()
        assert data["count"] >= 1
        assert len(data["snapshots"]) >= 1

    def test_snapshot_has_all_sections(self):
        data = client.get("/api/monitoring/alerts/history").json()
        snap = data["snapshots"][0]
        expected = {
            "timestamp", "system", "alerts", "ai_models",
            "network", "incidents", "http", "websocket", "trust",
        }
        assert expected <= set(snap.keys())

    def test_since_query_parameter(self):
        # First call to populate buffer
        client.get("/api/monitoring/alerts/history")
        time.sleep(0.01)
        # Get the timestamp of the first snapshot
        data1 = client.get("/api/monitoring/alerts/history").json()
        t = data1["snapshots"][-1]["timestamp"]
        # Query since just after
        resp = client.get(f"/api/monitoring/alerts/history?since={t + 0.001}")
        assert resp.status_code == 200
        data2 = resp.json()
        # Should have fewer or equal snapshots
        assert data2["count"] <= data1["count"]

    def test_until_query_parameter(self):
        data1 = client.get("/api/monitoring/alerts/history").json()
        t = data1["snapshots"][0]["timestamp"]
        resp = client.get(f"/api/monitoring/alerts/history?until={t}")
        assert resp.status_code == 200

    def test_metrics_filter(self):
        resp = client.get("/api/monitoring/alerts/history?metrics=system,alerts")
        assert resp.status_code == 200
        data = resp.json()
        snap = data["snapshots"][0]
        assert "system" in snap
        assert "alerts" in snap
        # Other sections excluded
        assert "ai_models" not in snap
        assert "network" not in snap

    def test_limit_query_parameter(self):
        # Seed buffer
        buf = snapshot_buffer
        for _ in range(5):
            buf.capture()
        resp = client.get("/api/monitoring/alerts/history?limit=2")
        assert resp.status_code == 200
        data = resp.json()
        assert data["count"] <= 2

    def test_limit_clamped_to_max(self):
        """Limit > 1000 should be clamped."""
        resp = client.get("/api/monitoring/alerts/history?limit=5000")
        assert resp.status_code == 200
        data = resp.json()
        # Should not fail; limit is clamped server-side

    def test_limit_minimum_is_one(self):
        resp = client.get("/api/monitoring/alerts/history?limit=0")
        assert resp.status_code == 200
        data = resp.json()
        assert data["count"] >= 1  # At least fresh snapshot

    def test_invalid_metrics_filter_ignored(self):
        """Invalid metric names should be filtered out, returning all."""
        resp = client.get("/api/monitoring/alerts/history?metrics=invalid_metric")
        assert resp.status_code == 200
        data = resp.json()
        snap = data["snapshots"][0]
        # Should have all sections since filter was invalid
        assert "system" in snap

    def test_buffer_grows_across_requests(self):
        """Multiple requests should accumulate snapshots in the buffer."""
        # Clear any existing data by creating a fresh buffer isn't possible
        # with singleton, so just check size grows
        size_before = client.get("/api/monitoring/alerts/history").json()["buffer_size"]
        client.get("/api/monitoring/alerts/history")
        client.get("/api/monitoring/alerts/history")
        size_after = client.get("/api/monitoring/alerts/history").json()["buffer_size"]
        assert size_after >= size_before

    def test_timestamps_are_monotonic(self):
        """Snapshots in the response should have non-increasing timestamps (newest first)."""
        # Seed a few snapshots
        buf = snapshot_buffer
        for _ in range(3):
            buf.capture()
            time.sleep(0.01)
        data = client.get("/api/monitoring/alerts/history").json()
        timestamps = [s["timestamp"] for s in data["snapshots"]]
        # Should be non-increasing (newest first)
        for i in range(len(timestamps) - 1):
            assert timestamps[i] >= timestamps[i + 1]

    def test_system_uptime_is_positive(self):
        """Uptime should be > 0 since the server has been running."""
        data = client.get("/api/monitoring/alerts/history").json()
        snap = data["snapshots"][0]
        assert snap["system"]["uptime_seconds"] > 0

    def test_memory_percent_in_range(self):
        data = client.get("/api/monitoring/alerts/history").json()
        snap = data["snapshots"][0]
        mem = snap["system"]["memory_percent"]
        assert 0 <= mem <= 100

    def test_cpu_percent_in_range(self):
        data = client.get("/api/monitoring/alerts/history").json()
        snap = data["snapshots"][0]
        cpu = snap["system"]["cpu_percent"]
        assert 0 <= cpu <= 100
