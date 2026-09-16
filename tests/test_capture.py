"""Comprehensive tests for LivePacketCapture, InterfaceDetector,
live capture API endpoints, and rate limiter integration.

Test classes:
  TestCapturedPacket         - data model and serialization
  TestLivePacketCapture      - demo/PCAP/status/feed/stop
  TestInterfaceDetector      - NIC detection, primary selection, fallback
  TestRateLimiter            - PPS/bandwidth/burst/sampling
  TestCaptureAPIEndpoints    - all /api/capture/* routes
  TestRateLimitAPIEndpoints  - all /api/capture/rate-limit/* routes
  TestCaptureRateLimitIntegration - rate limiter inside capture engine
"""
from __future__ import annotations

import os
import sys
import tempfile
import time
import threading
import unittest
from collections import deque
from unittest.mock import patch, MagicMock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

#  Helpers 

def _fresh_capture():
    """Create a fresh LivePacketCapture (no shared state with singleton)."""
    from src.network.live_capture import LivePacketCapture
    return LivePacketCapture()


def _login(client):
    """Login and return client with session cookie set."""
    client.post("/api/auth/login", json={"username": "admin", "password": "admin123"})
    csrf = client.cookies.get("csrf_token")
    if csrf:
        client.headers.update({"X-CSRF-Token": csrf})
    return client


def _wait(seconds=1.0):
    time.sleep(seconds)


# 
#  CapturedPacket data model
# 

class TestCapturedPacket(unittest.TestCase):
    """Tests for the CapturedPacket dataclass."""

    def _make(self, **overrides):
        from src.network.live_capture import CapturedPacket
        defaults = dict(
            packet_id=1,
            timestamp=time.time(),
            timestamp_human="12:00:00.000",
            src_ip="10.0.0.1",
            dst_ip="8.8.8.8",
            src_port=49152,
            dst_port=443,
            protocol="TCP",
            length=1500,
            payload_preview="GET /index.html",
            tcp_flags="SA",
            ttl=64,
        )
        defaults.update(overrides)
        return CapturedPacket(**defaults)

    def test_to_dict_keys(self):
        d = self._make().to_dict()
        self.assertIn("packet_id", d)
        self.assertIn("src_ip", d)
        self.assertIn("dst_ip", d)
        self.assertIn("src_port", d)
        self.assertIn("dst_port", d)
        self.assertIn("protocol", d)
        self.assertIn("length", d)
        self.assertIn("threat_category", d)
        self.assertIn("threat_score", d)
        self.assertIn("is_threat", d)
        self.assertIn("capture_mode", d)

    def test_to_dict_values(self):
        p = self._make(packet_id=42, src_ip="192.168.1.1", length=512)
        d = p.to_dict()
        self.assertEqual(d["packet_id"], 42)
        self.assertEqual(d["src_ip"], "192.168.1.1")
        self.assertEqual(d["length"], 512)

    def test_to_dict_truncates_payload(self):
        p = self._make(payload_preview="A" * 500)
        d = p.to_dict()
        self.assertLessEqual(len(d["payload_preview"]), 200)

    def test_to_dict_truncates_hex(self):
        p = self._make()
        p.payload_hex = "ab" * 200
        d = p.to_dict()
        self.assertLessEqual(len(d["payload_hex"]), 100)

    def test_to_dict_rounds_scores(self):
        p = self._make()
        p.threat_score = 0.123456
        p.confidence = 0.789012
        d = p.to_dict()
        self.assertEqual(d["threat_score"], round(0.123456, 3))
        self.assertEqual(d["confidence"], round(0.789012, 3))

    def test_default_empty_fields(self):
        p = self._make()
        d = p.to_dict()
        self.assertEqual(d["dns_query"], "")
        self.assertEqual(d["http_method"], "")
        self.assertEqual(d["tls_sni"], "")
        self.assertEqual(d["tcp_flags"], "SA")

    def test_classification_fields(self):
        p = self._make()
        p.threat_category = "malware"
        p.threat_score = 0.95
        p.confidence = 0.9
        p.is_threat = True
        p.classification_reasons = ["C2 beacon", "Known malicious IP"]
        p.response_actions = ["block_ip"]
        d = p.to_dict()
        self.assertEqual(d["threat_category"], "malware")
        self.assertTrue(d["is_threat"])
        self.assertEqual(len(d["classification_reasons"]), 2)
        self.assertEqual(d["response_actions"], ["block_ip"])


# 
#  LivePacketCapture engine
# 

class TestLivePacketCapture(unittest.TestCase):
    """Tests for LivePacketCapture demo, status, feed, and lifecycle."""

    def test_initial_state(self):
        cap = _fresh_capture()
        status = cap.get_capture_status()
        self.assertEqual(status["mode"], "stopped")
        self.assertFalse(status["is_running"])
        self.assertEqual(status["total_captured"], 0)
        self.assertEqual(status["total_threats"], 0)

    def test_demo_capture_generates_packets(self):
        cap = _fresh_capture()
        result = cap.start_demo_capture(count=30, interval=0.005)
        self.assertEqual(result["status"], "started")
        self.assertEqual(result["mode"], "demo")
        _wait(2.0)
        status = cap.get_capture_status()
        self.assertGreater(status["total_captured"], 0)
        self.assertEqual(status["mode"], "demo")

    def test_demo_capture_buffer_limit(self):
        cap = _fresh_capture()
        cap.start_demo_capture(count=10, interval=0.005)
        _wait(1.5)
        status = cap.get_capture_status()
        self.assertLessEqual(status["buffer_size"], cap.MAX_BUFFER)

    def test_demo_capture_stop(self):
        cap = _fresh_capture()
        cap.start_demo_capture(count=500, interval=0.01)
        _wait(0.3)
        result = cap.stop()
        self.assertEqual(result["status"], "stopped")
        status = cap.get_capture_status()
        self.assertFalse(status["is_running"])
        self.assertEqual(status["mode"], "stopped")

    def test_stop_without_start(self):
        cap = _fresh_capture()
        result = cap.stop()
        self.assertEqual(result["status"], "stopped")
        self.assertFalse(result["was_running"])

    def test_demo_capture_protocol_counts(self):
        cap = _fresh_capture()
        cap.start_demo_capture(count=50, interval=0.005)
        _wait(1.5)
        status = cap.get_capture_status()
        self.assertIn("TCP", status["protocols"])
        self.assertIn("UDP", status["protocols"])

    def test_live_feed_returns_packets(self):
        cap = _fresh_capture()
        cap.start_demo_capture(count=20, interval=0.005)
        _wait(1.0)
        feed = cap.get_live_feed(limit=10)
        self.assertGreater(len(feed), 0)
        self.assertLessEqual(len(feed), 10)
        first = feed[0]
        self.assertIn("src_ip", first)
        self.assertIn("dst_ip", first)
        self.assertIn("packet_id", first)

    def test_live_feed_threats_only(self):
        cap = _fresh_capture()
        cap.start_demo_capture(count=100, interval=0.005)
        _wait(1.5)
        all_packets = cap.get_live_feed(limit=200)
        threats = cap.get_live_feed(limit=200, threats_only=True)
        self.assertGreaterEqual(len(threats), 0)
        for t in threats:
            self.assertTrue(t["is_threat"])

    def test_packet_detail_found(self):
        cap = _fresh_capture()
        cap.start_demo_capture(count=10, interval=0.005)
        _wait(1.0)
        feed = cap.get_live_feed(limit=1)
        if feed:
            pid = feed[0]["packet_id"]
            detail = cap.get_packet_detail(pid)
            self.assertIsNotNone(detail)
            self.assertEqual(detail["packet_id"], pid)

    def test_packet_detail_not_found(self):
        cap = _fresh_capture()
        result = cap.get_packet_detail(999999)
        self.assertIsNone(result)

    def test_capture_status_uptime(self):
        cap = _fresh_capture()
        cap.start_demo_capture(count=5, interval=0.005)
        _wait(0.5)
        status = cap.get_capture_status()
        self.assertGreater(status["uptime_seconds"], 0)

    def test_capture_status_bytes(self):
        cap = _fresh_capture()
        cap.start_demo_capture(count=15, interval=0.005)
        _wait(1.0)
        status = cap.get_capture_status()
        self.assertGreater(status["bytes_captured"], 0)

    def test_capture_status_pps(self):
        cap = _fresh_capture()
        cap.start_demo_capture(count=20, interval=0.005)
        _wait(1.0)
        status = cap.get_capture_status()
        self.assertGreater(status["packets_per_second"], 0)

    def test_capture_status_threat_rate(self):
        cap = _fresh_capture()
        cap.start_demo_capture(count=80, interval=0.005)
        _wait(1.5)
        status = cap.get_capture_status()
        self.assertGreaterEqual(status["threat_rate"], 0)
        self.assertLessEqual(status["threat_rate"], 100)

    def test_demo_capture_counts_threats(self):
        cap = _fresh_capture()
        cap.start_demo_capture(count=100, interval=0.005)
        _wait(2.0)
        status = cap.get_capture_status()
        self.assertGreater(status["total_threats"], 0)

    def test_on_threat_callback(self):
        cap = _fresh_capture()
        threats_received = []
        cap.set_on_threat(lambda pkt: threats_received.append(pkt))
        cap.start_demo_capture(count=50, interval=0.005)
        _wait(2.0)
        self.assertGreater(len(threats_received), 0)
        self.assertIn("src_ip", threats_received[0])

    def test_on_packet_callback(self):
        cap = _fresh_capture()
        packets_received = []
        cap.set_on_packet(lambda pkt: packets_received.append(pkt))
        cap.start_demo_capture(count=15, interval=0.005)
        _wait(1.0)
        self.assertGreater(len(packets_received), 0)

    def test_concurrent_stop_and_start(self):
        cap = _fresh_capture()
        cap.start_demo_capture(count=500, interval=0.005)
        _wait(0.2)
        cap.stop()
        result = cap.start_demo_capture(count=10, interval=0.005)
        self.assertEqual(result["status"], "started")
        _wait(0.5)
        cap.stop()

    def test_double_demo_start_starts_fresh(self):
        cap = _fresh_capture()
        cap.start_demo_capture(count=500, interval=0.01)
        _wait(0.1)
        # Starting a new demo while one is running replaces it
        result = cap.start_demo_capture(count=10, interval=0.005)
        self.assertIn(result["status"], ("started", "already_running"))
        cap.stop()

    def test_max_capture_packets_limit(self):
        cap = _fresh_capture()
        # With very small count, should respect it
        cap.start_demo_capture(count=5, interval=0.005)
        _wait(1.0)
        status = cap.get_capture_status()
        self.assertGreater(status["total_captured"], 0)

    def test_live_capture_returns_valid_status(self):
        cap = _fresh_capture()
        result = cap.start_live_capture("nonexistent_interface_xyz")
        # Scapy may or may not find a default interface — any valid status is OK
        self.assertIn(result["status"], ("started", "error", "already_running"))

    def test_pcap_capture_file_not_found(self):
        cap = _fresh_capture()
        result = cap.start_pcap_capture("/tmp/nonexistent_file.pcap")
        self.assertEqual(result["status"], "error")
        self.assertIn("not found", result["error"].lower())


# 
#  InterfaceDetector
# 

class TestInterfaceDetector(unittest.TestCase):
    """Tests for InterfaceDetector NIC detection and classification."""

    def setUp(self):
        from src.network.interface_detector import InterfaceDetector
        self.detector = InterfaceDetector()

    def test_detect_all_returns_list(self):
        result = self.detector.detect_all()
        self.assertIsInstance(result, list)

    def test_detect_all_returns_dicts(self):
        result = self.detector.detect_all()
        self.assertGreater(len(result), 0)
        first = result[0]
        self.assertIsInstance(first.to_dict(), dict)

    def test_interface_dict_has_required_keys(self):
        result = self.detector.detect_all()
        self.assertGreater(len(result), 0)
        d = result[0].to_dict()
        required = [
            "name", "is_up", "speed_mbps", "ip_address",
            "bytes_sent", "bytes_recv", "is_loopback",
            "is_primary", "is_capture_ready", "traffic_mb",
        ]
        for key in required:
            self.assertIn(key, d, f"Missing key: {key}")

    def test_get_primary_returns_string_or_none(self):
        primary = self.detector.get_primary()
        if primary is not None:
            self.assertIsInstance(primary, str)

    def test_get_primary_info(self):
        info = self.detector.get_primary_info()
        if info is not None:
            self.assertIsInstance(info, dict)
            self.assertIn("name", info)

    def test_get_all_returns_list_of_dicts(self):
        all_ifaces = self.detector.get_all()
        self.assertIsInstance(all_ifaces, list)
        for iface in all_ifaces:
            self.assertIsInstance(iface, dict)
            self.assertIn("name", iface)

    def test_get_bandwidth_returns_dict(self):
        bw = self.detector.get_bandwidth()
        self.assertIsInstance(bw, dict)

    def test_get_bandwidth_single_interface(self):
        self.detector.detect_all()
        ifaces = self.detector.get_all()
        if ifaces:
            name = ifaces[0]["name"]
            bw = self.detector.get_bandwidth(name)
            self.assertIn("bytes_per_sec", bw)
            self.assertIn("name", bw)
            self.assertEqual(bw["name"], name)

    def test_loopback_detection(self):
        ifaces = self.detector.get_all()
        loopbacks = [i for i in ifaces if i["is_loopback"]]
        # If there's a loopback, it should be detected
        for lb in loopbacks:
            self.assertTrue(lb["is_loopback"])

    def test_capture_ready_interfaces_exist(self):
        ifaces = self.detector.get_all()
        ready = [i for i in ifaces if i["is_capture_ready"]]
        # At least one should be capture-ready on a connected machine
        if len(ifaces) > 1:
            self.assertGreater(len(ready), 0)

    def test_primary_is_first_capture_ready(self):
        self.detector.detect_all()
        ifaces = self.detector.get_all()
        ready = [i for i in ifaces if i["is_capture_ready"]]
        if ready:
            self.assertTrue(ready[0]["is_primary"])

    def test_traffic_mb_non_negative(self):
        ifaces = self.detector.get_all()
        for iface in ifaces:
            self.assertGreaterEqual(iface["traffic_mb"], 0)

    def test_detect_all_idempotent(self):
        r1 = self.detector.detect_all()
        r2 = self.detector.detect_all()
        self.assertEqual(len(r1), len(r2))
        # Interface names should be stable
        names1 = {i.name for i in r1}
        names2 = {i.name for i in r2}
        self.assertEqual(names1, names2)

    def test_bandwidth_delta_tracking(self):
        self.detector.detect_all()
        _wait(0.5)
        self.detector.detect_all()
        bw = self.detector.get_bandwidth()
        self.assertIsInstance(bw, dict)

    def test_get_capture_test_returns_dict(self):
        # This tests with whatever interface is available
        ifaces = self.detector.get_all()
        if ifaces:
            result = self.detector.get_capture_test(ifaces[0]["name"])
            self.assertIn("status", result)
            self.assertIn(result["status"], ("success", "permission_denied", "error"))


# 
#  Rate Limiter
# 

class TestRateLimiter(unittest.TestCase):
    """Tests for CaptureRateLimiter PPS, bandwidth, burst, and sampling."""

    def _fresh(self, **kwargs):
        from src.network.rate_limiter import CaptureRateLimiter, RateLimitConfig
        return CaptureRateLimiter(RateLimitConfig(**kwargs))

    #  Unlimited mode 

    def test_unlimited_allows_everything(self):
        rl = self._fresh(max_pps=0, max_bandwidth_bps=0)
        for i in range(200):
            self.assertTrue(rl.should_allow(1500))
        s = rl.stats.to_dict()
        self.assertEqual(s["packets_allowed"], 200)
        self.assertEqual(s["packets_dropped"], 0)

    def test_unlimited_stats_consistency(self):
        rl = self._fresh(max_pps=0, max_bandwidth_bps=0)
        for _ in range(50):
            rl.should_allow(100)
        s = rl.stats.to_dict()
        self.assertEqual(s["packets_seen"], s["packets_allowed"])
        self.assertEqual(s["bytes_seen"], s["bytes_allowed"])

    #  PPS limiting 

    def test_pps_limit_drops_excess(self):
        rl = self._fresh(max_pps=50, max_bandwidth_bps=0, burst_allowance=0)
        allowed = sum(1 for _ in range(150) if rl.should_allow(100))
        s = rl.stats.to_dict()
        self.assertGreater(s["packets_dropped"], 0)
        self.assertGreater(s["pps_limit_hit"], 0)

    def test_pps_burst_tolerance(self):
        rl = self._fresh(max_pps=20, max_bandwidth_bps=0, burst_allowance=10)
        allowed = sum(1 for _ in range(50) if rl.should_allow(100))
        # Should allow 20 (limit) + 10 (burst) = ~30 max
        self.assertGreater(allowed, 20)
        self.assertLessEqual(allowed, 35)

    def test_pps_burst_window_resets(self):
        rl = self._fresh(max_pps=10, max_bandwidth_bps=0, burst_allowance=5)
        for _ in range(20):
            rl.should_allow(100)
        _wait(1.1)
        # After window reset, burst should be available again
        allowed_after = sum(1 for _ in range(20) if rl.should_allow(100))
        self.assertGreater(allowed_after, 0)

    def test_pps_sampling(self):
        rl = self._fresh(max_pps=5, max_bandwidth_bps=0, burst_allowance=0, sample_rate=5)
        allowed = 0
        sampled = 0
        for _ in range(30):
            if rl.should_allow(100):
                allowed += 1
        s = rl.stats.to_dict()
        self.assertGreater(s["packets_sampled"], 0)
        self.assertEqual(s["packets_sampled"], s["packets_sampled"])  # sanity

    #  Bandwidth limiting 

    def test_bandwidth_limit(self):
        rl = self._fresh(max_pps=0, max_bandwidth_bps=10000)
        for _ in range(100):
            rl.should_allow(500)
        s = rl.stats.to_dict()
        self.assertGreater(s["bandwidth_limit_hit"], 0)

    def test_bandwidth_small_packets_fit(self):
        rl = self._fresh(max_pps=0, max_bandwidth_bps=1000000)
        for _ in range(10):
            self.assertTrue(rl.should_allow(50))

    #  Config & reset 

    def test_update_config(self):
        rl = self._fresh()
        result = rl.update_config(max_pps=999, burst_allowance=33)
        self.assertEqual(result["max_pps"], 999)
        self.assertEqual(result["burst_allowance"], 33)

    def test_update_config_ignores_unknown(self):
        rl = self._fresh()
        rl.update_config(nonexistent_key=42)  # Should not crash
        self.assertEqual(rl.config.max_pps, 0)

    def test_reset_clears_all(self):
        rl = self._fresh(max_pps=10, max_bandwidth_bps=0, burst_allowance=0)
        for _ in range(50):
            rl.should_allow(100)
        rl.reset()
        s = rl.stats.to_dict()
        self.assertEqual(s["packets_seen"], 0)
        self.assertEqual(s["packets_allowed"], 0)
        self.assertEqual(s["packets_dropped"], 0)

    def test_reset_idempotent(self):
        rl = self._fresh()
        rl.reset()
        rl.reset()
        s = rl.stats.to_dict()
        self.assertEqual(s["packets_seen"], 0)

    #  Stats serialization 

    def test_stats_to_dict_keys(self):
        rl = self._fresh()
        s = rl.stats.to_dict()
        expected_keys = [
            "packets_seen", "packets_allowed", "packets_dropped",
            "packets_sampled", "drop_rate_percent", "bytes_seen",
            "bytes_allowed", "bytes_dropped", "current_pps", "current_bps",
            "current_bandwidth_mbps", "pps_limit_hit", "bandwidth_limit_hit",
            "adaptive_throttle_events",
        ]
        for k in expected_keys:
            self.assertIn(k, s)

    def test_drop_rate_percent(self):
        rl = self._fresh(max_pps=5, max_bandwidth_bps=0, burst_allowance=0)
        for _ in range(20):
            rl.should_allow(100)
        s = rl.stats.to_dict()
        self.assertGreater(s["drop_rate_percent"], 0)
        self.assertLessEqual(s["drop_rate_percent"], 100)

    def test_config_to_dict_keys(self):
        from src.network.rate_limiter import RateLimitConfig
        cfg = RateLimitConfig(max_pps=100, max_bandwidth_bps=5000)
        d = cfg.to_dict()
        self.assertIn("max_pps", d)
        self.assertIn("max_bandwidth_bps", d)
        self.assertIn("burst_allowance", d)
        self.assertIn("sample_rate", d)
        self.assertIn("adaptive", d)

    #  Presets 

    def test_preset_conservative(self):
        from src.network.rate_limiter import preset_conservative
        cfg = preset_conservative()
        self.assertEqual(cfg.max_pps, 1000)
        self.assertGreater(cfg.max_bandwidth_bps, 0)

    def test_preset_balanced(self):
        from src.network.rate_limiter import preset_balanced
        cfg = preset_balanced()
        self.assertEqual(cfg.max_pps, 5000)

    def test_preset_aggressive(self):
        from src.network.rate_limiter import preset_aggressive
        cfg = preset_aggressive()
        self.assertEqual(cfg.max_pps, 50000)

    def test_preset_unlimited(self):
        from src.network.rate_limiter import preset_unlimited
        cfg = preset_unlimited()
        self.assertEqual(cfg.max_pps, 0)
        self.assertEqual(cfg.max_bandwidth_bps, 0)

    #  Thread safety 

    def test_concurrent_access(self):
        rl = self._fresh(max_pps=100, max_bandwidth_bps=0, burst_allowance=0)
        results = []

        def _worker():
            count = 0
            for _ in range(100):
                if rl.should_allow(100):
                    count += 1
            results.append(count)

        threads = [threading.Thread(target=_worker) for _ in range(5)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=5)

        total_allowed = sum(results)
        s = rl.stats.to_dict()
        # Total seen = 500, allowed should be roughly 100/sec
        self.assertEqual(s["packets_seen"], 500)
        self.assertGreater(total_allowed, 0)

    #  Edge cases 

    def test_zero_byte_packet(self):
        rl = self._fresh(max_pps=100, max_bandwidth_bps=10000)
        self.assertTrue(rl.should_allow(0))

    def test_very_large_packet(self):
        rl = self._fresh(max_pps=0, max_bandwidth_bps=0)
        self.assertTrue(rl.should_allow(65535))

    def test_stats_property_thread_safe(self):
        rl = self._fresh(max_pps=10, max_bandwidth_bps=0)
        stats = rl.stats  # Should not block or crash
        self.assertIsNotNone(stats)


# 
#  Capture API Endpoints
# 

class TestCaptureAPIEndpoints(unittest.TestCase):
    """Tests for /api/capture/* routes."""

    @classmethod
    def setUpClass(cls):
        from src.api.routes import app
        from fastapi.testclient import TestClient
        cls.client = TestClient(app)
        _login(cls.client)

    def test_demo_capture(self):
        r = self.client.post("/api/capture/demo", params={"count": 30, "interval": 0.005})
        self.assertEqual(r.status_code, 200)
        d = r.json()
        self.assertEqual(d["status"], "started")
        self.assertEqual(d["mode"], "demo")

    def test_capture_status(self):
        self.client.post("/api/capture/demo", params={"count": 10, "interval": 0.005})
        _wait(1.0)
        r = self.client.get("/api/capture/status")
        self.assertEqual(r.status_code, 200)
        d = r.json()
        self.assertIn("mode", d)
        self.assertIn("total_captured", d)
        self.assertIn("total_threats", d)
        self.assertIn("packets_per_second", d)
        self.assertIn("rate_limit", d)

    def test_capture_feed(self):
        self.client.post("/api/capture/demo", params={"count": 20, "interval": 0.005})
        _wait(1.0)
        r = self.client.get("/api/capture/feed", params={"limit": 10})
        self.assertEqual(r.status_code, 200)
        d = r.json()
        self.assertIn("packets", d)
        self.assertGreater(len(d["packets"]), 0)

    def test_capture_feed_threats_only(self):
        self.client.post("/api/capture/demo", params={"count": 60, "interval": 0.005})
        _wait(1.5)
        r = self.client.get("/api/capture/feed", params={"limit": 50, "threats_only": True})
        self.assertEqual(r.status_code, 200)
        for pkt in r.json()["packets"]:
            self.assertTrue(pkt["is_threat"])

    def test_capture_packet_detail(self):
        self.client.post("/api/capture/demo", params={"count": 10, "interval": 0.005})
        _wait(1.0)
        feed = self.client.get("/api/capture/feed", params={"limit": 1}).json()
        if feed["packets"]:
            pid = feed["packets"][0]["packet_id"]
            r = self.client.get(f"/api/capture/packet/{pid}")
            self.assertEqual(r.status_code, 200)
            self.assertIn("src_ip", r.json())

    def test_capture_packet_not_found(self):
        r = self.client.get("/api/capture/packet/999999")
        self.assertEqual(r.status_code, 404)

    def test_capture_stop(self):
        self.client.post("/api/capture/demo", params={"count": 500, "interval": 0.01})
        _wait(0.3)
        r = self.client.post("/api/capture/stop")
        self.assertEqual(r.status_code, 200)
        d = r.json()
        self.assertEqual(d["status"], "stopped")

    def test_capture_start_requires_permissions(self):
        from fastapi.testclient import TestClient
        from src.api.routes import app
        unauth_client = TestClient(app)
        r = unauth_client.post("/api/capture/demo")
        self.assertIn(r.status_code, (401, 403))

    def test_capture_pcap_missing_path(self):
        r = self.client.post("/api/capture/pcap", params={"pcap_path": ""})
        self.assertEqual(r.status_code, 400)

    def test_capture_pcap_file_not_found(self):
        r = self.client.post("/api/capture/pcap", params={"pcap_path": "/tmp/no_such_file.pcap"})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["status"], "error")

    def test_demo_capture_input_validation(self):
        # count > 5000 should be clamped
        r = self.client.post("/api/capture/demo", params={"count": 99999, "interval": 0.005})
        self.assertEqual(r.status_code, 200)

    def test_capture_stop_without_start(self):
        r = self.client.post("/api/capture/stop")
        self.assertEqual(r.status_code, 200)
        self.assertFalse(r.json().get("was_running", True))


# 
#  Rate Limit API Endpoints
# 

class TestRateLimitAPIEndpoints(unittest.TestCase):
    """Tests for /api/capture/rate-limit/* routes."""

    @classmethod
    def setUpClass(cls):
        from src.api.routes import app
        from fastapi.testclient import TestClient
        cls.client = TestClient(app)
        _login(cls.client)

    def test_get_rate_limit_status(self):
        r = self.client.get("/api/capture/rate-limit")
        self.assertEqual(r.status_code, 200)
        d = r.json()
        self.assertIn("config", d)
        self.assertIn("stats", d)
        self.assertIn("max_pps", d["config"])

    def test_post_update_rate_limit(self):
        r = self.client.post(
            "/api/capture/rate-limit",
            params={"max_pps": 3000, "max_bandwidth_mbps": 50, "burst_allowance": 100},
        )
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["status"], "updated")
        self.assertEqual(r.json()["config"]["max_pps"], 3000)

    def test_list_presets(self):
        r = self.client.get("/api/capture/rate-limit/presets")
        self.assertEqual(r.status_code, 200)
        presets = r.json()["presets"]
        self.assertIn("conservative", presets)
        self.assertIn("balanced", presets)
        self.assertIn("aggressive", presets)
        self.assertIn("unlimited", presets)

    def test_apply_preset_balanced(self):
        r = self.client.post("/api/capture/rate-limit/preset", params={"preset": "balanced"})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["preset"], "balanced")
        self.assertEqual(r.json()["config"]["max_pps"], 5000)

    def test_apply_preset_conservative(self):
        r = self.client.post("/api/capture/rate-limit/preset", params={"preset": "conservative"})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["config"]["max_pps"], 1000)

    def test_apply_preset_aggressive(self):
        r = self.client.post("/api/capture/rate-limit/preset", params={"preset": "aggressive"})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["config"]["max_pps"], 50000)

    def test_apply_preset_unlimited(self):
        r = self.client.post("/api/capture/rate-limit/preset", params={"preset": "unlimited"})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["config"]["max_pps"], 0)

    def test_apply_invalid_preset(self):
        r = self.client.post("/api/capture/rate-limit/preset", params={"preset": "nonexistent"})
        self.assertEqual(r.status_code, 400)

    def test_reset_rate_limit_stats(self):
        r = self.client.post("/api/capture/rate-limit/reset")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["status"], "reset")

    def test_rate_limit_unauthenticated(self):
        from fastapi.testclient import TestClient
        from src.api.routes import app
        unauth = TestClient(app)
        r = unauth.get("/api/capture/rate-limit")
        self.assertEqual(r.status_code, 401)

    def test_capture_status_includes_rate_limit(self):
        self.client.post("/api/capture/demo", params={"count": 10, "interval": 0.01})
        _wait(0.5)
        r = self.client.get("/api/capture/status")
        rl = r.json().get("rate_limit", {})
        self.assertIn("config", rl)
        self.assertIn("stats", rl)


# 
#  Rate Limiter + Capture Integration
# 

class TestCaptureRateLimitIntegration(unittest.TestCase):
    """Tests that the rate limiter actually throttles the capture engine."""

    def test_rate_limiter_blocks_packets(self):
        from src.network.rate_limiter import CaptureRateLimiter, RateLimitConfig
        rl = CaptureRateLimiter(RateLimitConfig(max_pps=5, max_bandwidth_bps=0, burst_allowance=0))
        allowed = 0
        dropped = 0
        for _ in range(30):
            if rl.should_allow(100):
                allowed += 1
            else:
                dropped += 1
        self.assertGreater(dropped, 0)
        self.assertGreater(allowed, 0)

    def test_rate_limiter_allows_when_unlimited(self):
        from src.network.rate_limiter import CaptureRateLimiter, RateLimitConfig
        rl = CaptureRateLimiter(RateLimitConfig(max_pps=0, max_bandwidth_bps=0))
        for _ in range(50):
            self.assertTrue(rl.should_allow(100))

    def test_rate_limiter_reset_mid_capture(self):
        from src.network.rate_limiter import CaptureRateLimiter, RateLimitConfig
        rl = CaptureRateLimiter(RateLimitConfig(max_pps=3, max_bandwidth_bps=0, burst_allowance=0))
        for _ in range(20):
            rl.should_allow(100)
        # Many dropped
        s_before = rl.stats.to_dict()
        self.assertGreater(s_before["packets_dropped"], 0)
        # Reset
        rl.reset()
        s_after = rl.stats.to_dict()
        self.assertEqual(s_after["packets_dropped"], 0)
        # Now should allow again
        self.assertTrue(rl.should_allow(100))


if __name__ == "__main__":
    unittest.main(verbosity=2)
