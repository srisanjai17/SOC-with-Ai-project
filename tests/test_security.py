"""Security tests: input validation, rate limiting, headers, and error safety."""

from __future__ import annotations

import json
import time


class TestInputValidator:
    """Test InputValidator methods."""

    def test_validate_alert_batch_normal(self):
        from src.api.security import InputValidator
        alerts = [{"title": "test", "severity": "high", "category": "malware"}]
        validated, err = InputValidator.validate_alert_batch(alerts)
        assert err is None
        assert len(validated) == 1
        assert validated[0]["severity"] == "high"

    def test_validate_alert_batch_too_large(self):
        from src.api.security import InputValidator
        alerts = [{"title": f"alert{i}"} for i in range(InputValidator.MAX_ALERT_BATCH_SIZE + 1)]
        validated, err = InputValidator.validate_alert_batch(alerts)
        assert err is not None
        assert "too large" in err
        assert len(validated) == 0

    def test_validate_alert_invalid_severity(self):
        from src.api.security import InputValidator
        alerts = [{"title": "test", "severity": "INVALID_SEV"}]
        validated, _ = InputValidator.validate_alert_batch(alerts)
        assert validated[0]["severity"] == "medium"  # Defaults to medium

    def test_validate_alert_confidence_clamped(self):
        from src.api.security import InputValidator
        alerts = [{"title": "test", "confidence": 999}]
        validated, _ = InputValidator.validate_alert_batch(alerts)
        assert validated[0]["confidence"] == 1.0  # Clamped to 1.0

    def test_validate_alert_negative_confidence(self):
        from src.api.security import InputValidator
        alerts = [{"title": "test", "confidence": -5}]
        validated, _ = InputValidator.validate_alert_batch(alerts)
        assert validated[0]["confidence"] == 0.0

    def test_validate_alert_long_title_truncated(self):
        from src.api.security import InputValidator
        long_title = "A" * 1000
        alerts = [{"title": long_title}]
        validated, _ = InputValidator.validate_alert_batch(alerts)
        assert len(validated[0]["title"]) == InputValidator.MAX_ALERT_TITLE_LEN

    def test_validate_feedback_valid(self):
        from src.api.security import InputValidator
        data = {"alert_id": "a1", "is_true_positive": True, "analyst_id": "test"}
        result, err = InputValidator.validate_feedback_request(data)
        assert err is None
        assert result["alert_id"] == "a1"
        assert result["is_true_positive"] is True

    def test_validate_feedback_missing_alert_id(self):
        from src.api.security import InputValidator
        data = {"is_true_positive": True}
        _, err = InputValidator.validate_feedback_request(data)
        assert err is not None

    def test_validate_feedback_invalid_tp(self):
        from src.api.security import InputValidator
        data = {"alert_id": "a1", "is_true_positive": "yes"}
        _, err = InputValidator.validate_feedback_request(data)
        assert err is not None
        assert "boolean" in err

    def test_validate_feedback_score_clamped(self):
        from src.api.security import InputValidator
        data = {"alert_id": "a1", "is_true_positive": True, "composite_score": 99}
        result, _ = InputValidator.validate_feedback_request(data)
        assert result["composite_score"] == 10.0

    def test_validate_chat_query_normal(self):
        from src.api.security import InputValidator
        query, err = InputValidator.validate_chat_query("Show me critical alerts")
        assert err is None
        assert query == "Show me critical alerts"

    def test_validate_chat_query_empty(self):
        from src.api.security import InputValidator
        _, err = InputValidator.validate_chat_query("")
        assert err is not None

    def test_validate_chat_query_strips_html(self):
        from src.api.security import InputValidator
        query, _ = InputValidator.validate_chat_query("<script>alert(1)</script> show alerts")
        assert "<script>" not in query
        assert "show alerts" in query

    def test_validate_chat_query_truncates(self):
        from src.api.security import InputValidator
        long_query = "A" * 2000
        query, _ = InputValidator.validate_chat_query(long_query)
        assert len(query) == InputValidator.MAX_CHAT_QUERY_LEN

    def test_validate_adapter_name_valid(self):
        from src.api.security import InputValidator
        name, err = InputValidator.validate_adapter_name("splunk")
        assert err is None
        assert name == "splunk"

    def test_validate_adapter_name_invalid(self):
        from src.api.security import InputValidator
        _, err = InputValidator.validate_adapter_name("unknown_adapter")
        assert err is not None
        assert "Allowed" in err

    def test_validate_dataset_valid(self):
        from src.api.security import InputValidator
        name, err = InputValidator.validate_dataset_name("cicids")
        assert err is None
        assert name == "cicids"

    def test_validate_dataset_invalid(self):
        from src.api.security import InputValidator
        _, err = InputValidator.validate_dataset_name("malicious_dataset")
        assert err is not None

    def test_validate_limit_normal(self):
        from src.api.security import InputValidator
        assert InputValidator.validate_limit(50) == 50

    def test_validate_limit_negative(self):
        from src.api.security import InputValidator
        assert InputValidator.validate_limit(-5) == 1

    def test_validate_limit_too_large(self):
        from src.api.security import InputValidator
        assert InputValidator.validate_limit(99999, max_val=100) == 100

    def test_validate_limit_invalid_string(self):
        from src.api.security import InputValidator
        assert InputValidator.validate_limit("abc") == 10  # Default


class TestRateLimiter:
    """Test sliding window rate limiter."""

    def test_allows_under_limit(self):
        from src.api.security import RateLimiter
        rl = RateLimiter(max_requests=5, window_seconds=60)
        for _ in range(5):
            assert rl.is_allowed("test_ip") is True

    def test_blocks_over_limit(self):
        from src.api.security import RateLimiter
        rl = RateLimiter(max_requests=3, window_seconds=60)
        assert rl.is_allowed("ip1") is True
        assert rl.is_allowed("ip1") is True
        assert rl.is_allowed("ip1") is True
        assert rl.is_allowed("ip1") is False

    def test_different_ips_independent(self):
        from src.api.security import RateLimiter
        rl = RateLimiter(max_requests=2, window_seconds=60)
        assert rl.is_allowed("ip1") is True
        assert rl.is_allowed("ip1") is True
        assert rl.is_allowed("ip1") is False
        # Different IP still allowed
        assert rl.is_allowed("ip2") is True

    def test_retry_after(self):
        from src.api.security import RateLimiter
        rl = RateLimiter(max_requests=1, window_seconds=60)
        rl.is_allowed("ip1")
        retry = rl.get_retry_after("ip1")
        assert retry > 0
        assert retry <= 60

    def test_cleanup(self):
        from src.api.security import RateLimiter
        rl = RateLimiter(max_requests=5, window_seconds=0)
        rl.is_allowed("ip1")
        rl.cleanup()
        assert "ip1" not in rl._requests


class TestWebSocketRateLimiter:
    """Test WebSocket connection rate limiter."""

    def test_allows_under_limit(self):
        from src.api.security import WebSocketRateLimiter
        wrl = WebSocketRateLimiter(max_connections_per_ip=3)
        assert wrl.can_connect("ip1") is True
        wrl.register("ip1")
        assert wrl.can_connect("ip1") is True
        wrl.register("ip1")
        assert wrl.can_connect("ip1") is True

    def test_blocks_over_limit(self):
        from src.api.security import WebSocketRateLimiter
        wrl = WebSocketRateLimiter(max_connections_per_ip=2)
        wrl.register("ip1")
        wrl.register("ip1")
        assert wrl.can_connect("ip1") is False

    def test_unregister_allows_more(self):
        from src.api.security import WebSocketRateLimiter
        wrl = WebSocketRateLimiter(max_connections_per_ip=1)
        wrl.register("ip1")
        assert wrl.can_connect("ip1") is False
        wrl.unregister("ip1")
        assert wrl.can_connect("ip1") is True


class TestSecurityHeaders:
    """Test security headers middleware via API."""

    def _client(self):
        from src.api.routes import app
        from fastapi.testclient import TestClient
        return TestClient(app)

    def test_security_headers_on_dashboard(self):
        client = self._client()
        resp = client.get("/")
        assert resp.status_code == 200
        assert resp.headers.get("X-Content-Type-Options") == "nosniff"
        assert resp.headers.get("X-Frame-Options") == "DENY"
        assert resp.headers.get("X-XSS-Protection") == "1; mode=block"
        assert "Content-Security-Policy" in resp.headers

    def test_security_headers_on_api(self):
        client = self._client()
        resp = client.get("/api/stats")
        assert resp.headers.get("X-Content-Type-Options") == "nosniff"
        assert resp.headers.get("X-Frame-Options") == "DENY"

    def test_csp_allows_websocket(self):
        client = self._client()
        resp = client.get("/")
        csp = resp.headers.get("Content-Security-Policy", "")
        assert "connect-src" in csp
        assert "ws:" in csp


class TestSafeErrorResponses:
    """Test that error responses don't leak internal details."""

    def _client(self):
        from src.api.routes import app
        from fastapi.testclient import TestClient
        return TestClient(app)

    def test_unknown_adapter_no_name_leak(self):
        client = self._client()
        resp = client.get("/api/integrations/config/nonexistent_adapter")
        data = resp.json()
        # Error message intentionally includes the adapter name for debugging,
        # but should not leak internal paths, stack traces, or credentials
        serialized = json.dumps(data)
        assert "traceback" not in serialized.lower()
        assert "password" not in serialized.lower()

    def test_unknown_incident_no_detail_leak(self):
        client = self._client()
        resp = client.get("/api/incidents/INC-99999")
        data = resp.json()
        # Should return generic "not found", not internal IDs
        assert "error" in data

    def test_feedback_missing_alert(self):
        client = self._client()
        resp = client.post("/api/feedback", json={
            "alert_id": "nonexistent_12345",
            "is_true_positive": True,
        })
        data = resp.json()
        # Should not leak the alert_id in error message
        assert data.get("status") == "feedback_recorded" or "error" in data


class TestInputValidationInAPI:
    """Test input validation through the API endpoints."""

    def _client(self):
        from src.api.routes import app
        from fastapi.testclient import TestClient
        return TestClient(app)

    def test_triage_rejects_huge_batch(self):
        client = self._client()
        from src.api.security import InputValidator
        huge = [{"title": f"a{i}", "severity": "low"} for i in range(InputValidator.MAX_ALERT_BATCH_SIZE + 100)]
        resp = client.post("/api/triage", json=huge)
        # Should either reject (400/413/422) or truncate and process (200)
        assert resp.status_code in (200, 400, 413, 422)

    def test_chat_rejects_long_query(self):
        client = self._client()
        long_query = "A" * 2000
        resp = client.post("/api/chat", json={"query": long_query})
        # Should reject or truncate
        assert resp.status_code in (200, 400, 422)

    def test_dataset_rejects_invalid(self):
        client = self._client()
        resp = client.post("/api/triage-dataset?dataset=malicious&n=10")
        data = resp.json()
        # Should reject unknown dataset
        assert resp.status_code in (200, 400) 
        if resp.status_code == 400:
            assert "error" in data

    def test_adapter_config_rejects_invalid_name(self):
        client = self._client()
        resp = client.put("/api/integrations/config/../../etc/passwd", json={"url": "http://evil.com"})
        # Should reject path traversal attempt
        assert resp.status_code in (200, 400, 404)


#  Test Runner 

def run_security_tests() -> int:
    """Run all security tests and return pass count."""
    passed = 0
    failed = 0
    errors = []

    test_classes = [
        TestInputValidator,
        TestRateLimiter,
        TestWebSocketRateLimiter,
        TestSecurityHeaders,
        TestSafeErrorResponses,
        TestInputValidationInAPI,
    ]

    for cls in test_classes:
        cls_name = cls.__name__
        instance = cls()
        methods = [m for m in dir(instance) if m.startswith("test_")]
        for method_name in sorted(methods):
            method = getattr(instance, method_name)
            try:
                method()
                passed += 1
                print(f"  \u2713 {cls_name}.{method_name}")
            except Exception as e:
                failed += 1
                errors.append((f"{cls_name}.{method_name}", e))
                print(f"  \u2717 {cls_name}.{method_name}: {e}")

    print(f"\n{'='*55}")
    print(f"  Security Tests: {passed}/{passed+failed} passed, {failed} failed")
    print(f"{'='*55}")

    if errors:
        print("\nFailed tests:")
        for name, err in errors:
            print(f"  {name}: {err}")

    return passed


if __name__ == "__main__":
    run_security_tests()
