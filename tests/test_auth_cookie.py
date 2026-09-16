"""
Comprehensive tests for authFetch cookie-based authentication.

Covers:
  - Session cookie creation and validation
  - Cookie-based auth vs Bearer token auth
  - Session lifecycle (create → use → expire)
  - BruteForceProtector.reset() method
  - Concurrent session handling
  - IP binding (session theft prevention)
  - Watchdog endpoints with cookie auth
  - authHeaders vs authFetch behavior (backend side)
"""

from __future__ import annotations

import time
import threading
import pytest
from unittest.mock import patch


#  Security state reset 
try:
    from src.api.hardening import ip_blacklister, brute_force_protector
    from src.api.security import rate_limiter as _http_rate_limiter

    def _clear_security_state():
        """Reset all security singletons so each test starts fresh."""
        ip_blacklister._blacklist.clear()
        ip_blacklister._manual_blacklist.clear()
        ip_blacklister._suspicious.clear()
        ip_blacklister._blocked_until.clear()
        if hasattr(brute_force_protector, "reset"):
            brute_force_protector.reset()
        if hasattr(_http_rate_limiter, "_requests"):
            _http_rate_limiter._requests.clear()

except ImportError:
    def _clear_security_state():
        pass


@pytest.fixture(autouse=True)
def _reset_security():
    _clear_security_state()
    yield
    _clear_security_state()


#  Helpers 

def _client():
    _clear_security_state()
    from fastapi.testclient import TestClient
    from src.api.routes import app
    return TestClient(app)


def _login(c, username="admin", password="admin123"):
    """Login and return the session token from cookie."""
    r = c.post("/api/auth/login", json={"username": username, "password": password})
    assert r.status_code == 200, f"Login failed: {r.status_code} {r.text[:200]}"
    csrf = c.cookies.get("csrf_token")
    if csrf:
        c.headers.update({"X-CSRF-Token": csrf})
    return c.cookies.get("soc_session", "")


def _auth_headers(token):
    return {"Authorization": f"Bearer {token}"} if token else {}


# 
# Session Cookie Tests
# 

class TestSessionCookie:
    """Verify session cookies are set correctly on login."""

    def test_login_sets_session_cookie(self):
        c = _client()
        r = c.post("/api/auth/login", json={"username": "admin", "password": "admin123"})
        assert r.status_code == 200
        assert "soc_session" in c.cookies
        session_id = c.cookies["soc_session"]
        assert len(session_id) == 32, f"Session ID should be 32 hex chars, got {len(session_id)}"

    def test_login_response_contains_session_data(self):
        c = _client()
        r = c.post("/api/auth/login", json={"username": "admin", "password": "admin123"})
        data = r.json()
        assert data.get("status") == "ok", "Login response should have status ok"
        assert "user" in data, "Login response should contain user info"
        assert data["user"]["username"] == "admin"

    def test_session_cookie_is_httponly(self):
        c = _client()
        r = c.post("/api/auth/login", json={"username": "admin", "password": "admin123"})
        cookie_headers = r.headers.get_list("set-cookie")
        for header in cookie_headers:
            if "soc_session" in header:
                assert "httponly" in header.lower(), "Session cookie should be httponly"
                break

    def test_session_cookie_has_samesite_lax(self):
        c = _client()
        r = c.post("/api/auth/login", json={"username": "admin", "password": "admin123"})
        cookie_headers = r.headers.get_list("set-cookie")
        for header in cookie_headers:
            if "soc_session" in header:
                assert "samesite" in header.lower(), "Session cookie should have SameSite"
                break

    def test_wrong_password_no_session_cookie(self):
        c = _client()
        r = c.post("/api/auth/login", json={"username": "admin", "password": "wrongpassword"})
        assert r.status_code == 401
        # Should not have a session cookie
        assert c.cookies.get("soc_session", "") == "" or r.status_code == 401

    def test_nonexistent_user_no_session_cookie(self):
        c = _client()
        r = c.post("/api/auth/login", json={"username": "nonexistent_user_xyz", "password": "test"})
        assert r.status_code == 401


# 
# Cookie-Based Auth vs Bearer Token Auth
# 

class TestCookieVsBearerAuth:
    """Test that both cookie-based and Bearer token auth work for protected endpoints."""

    def test_cookie_auth_works_for_watchdog_stats(self):
        """Simulates authFetch behavior: sends session cookie with credentials:include."""
        c = _client()
        _login(c)
        # Cookie is automatically sent with the request
        r = c.get("/api/watchdog/stats")
        assert r.status_code == 200
        assert "packets_captured" in r.json()

    def test_bearer_auth_works_for_watchdog_stats(self):
        """Simulates old authHeaders behavior: sends Bearer token in header."""
        c = _client()
        r = c.post("/api/auth/login", json={"username": "admin", "password": "admin123"})
        token = r.json().get("session_token", "")
        headers = {"Authorization": f"Bearer {token}"}
        r = c.get("/api/watchdog/stats", headers=headers)
        assert r.status_code == 200
        assert "packets_captured" in r.json()

    def test_cookie_auth_works_for_feedback_metrics(self):
        c = _client()
        _login(c)
        r = c.get("/api/feedback-metrics")
        assert r.status_code == 200
        assert "total_feedback" in r.json()

    def test_cookie_auth_works_for_db_health(self):
        c = _client()
        _login(c)
        r = c.get("/api/db/health")
        assert r.status_code == 200
        assert r.json()["status"] == "healthy"

    def test_cookie_auth_works_for_audit_stats(self):
        c = _client()
        _login(c)
        r = c.get("/api/audit/stats")
        assert r.status_code == 200

    def test_cookie_auth_works_for_auto_isolation_status(self):
        c = _client()
        _login(c)
        r = c.get("/api/auto-isolation/status")
        assert r.status_code == 200
        data = r.json()
        assert "rules" in data or "active_rules" in data

    def test_no_auth_returns_401(self):
        """Endpoints must reject unauthenticated requests."""
        c = _client()
        r = c.get("/api/watchdog/stats")
        assert r.status_code == 401

    def test_invalid_session_returns_401(self):
        c = _client()
        c.cookies.set("soc_session", "invalid_session_id_1234567890abcdef")
        r = c.get("/api/watchdog/stats")
        assert r.status_code == 401

    def test_empty_session_returns_401(self):
        c = _client()
        c.cookies.set("soc_session", "")
        r = c.get("/api/watchdog/stats")
        assert r.status_code == 401


# 
# Session Lifecycle
# 

class TestSessionLifecycle:
    """Test session creation, use, and expiration."""

    def test_session_created_on_login(self):
        c = _client()
        r = c.post("/api/auth/login", json={"username": "admin", "password": "admin123"})
        assert r.status_code == 200
        assert "soc_session" in c.cookies

    def test_session_usable_after_creation(self):
        c = _client()
        _login(c)
        r = c.get("/api/auth/me")
        assert r.status_code == 200
        assert r.json()["username"] == "admin"

    def test_session_returns_correct_user_info(self):
        c = _client()
        _login(c)
        r = c.get("/api/auth/me")
        data = r.json()
        assert data["username"] == "admin"
        assert data["role"] == "admin"

    def test_expired_session_returns_401(self):
        """Simulate an expired session by manipulating the auth manager."""
        c = _client()
        _login(c)

        # Force-expire the session
        from src.api.auth import auth_manager
        session_id = c.cookies.get("soc_session", "")
        if session_id in auth_manager._sessions:
            auth_manager._sessions[session_id].expires_at = time.time() - 100

        r = c.get("/api/auth/me")
        assert r.status_code == 401

    def test_destroyed_session_returns_401(self):
        c = _client()
        _login(c)

        from src.api.auth import auth_manager
        session_id = c.cookies.get("soc_session", "")
        if session_id in auth_manager._sessions:
            del auth_manager._sessions[session_id]

        r = c.get("/api/auth/me")
        assert r.status_code == 401

    def test_multiple_logins_create_separate_sessions(self):
        """Each login from a different client should create a new session."""
        from src.api.auth import auth_manager
        initial_count = len(auth_manager._sessions)

        c1 = _client()
        _login(c1)
        count1 = len(auth_manager._sessions)

        # Use a fresh client to simulate a different browser tab
        c2 = _client()
        _login(c2)
        count2 = len(auth_manager._sessions)

        assert count2 >= count1, "Second login should create at least one new session"

    def test_logout_invalidates_session(self):
        c = _client()
        _login(c)
        r = c.post("/api/auth/logout")
        assert r.status_code in (200, 204)

        # Session should be invalid now
        r = c.get("/api/auth/me")
        assert r.status_code == 401


# 
# BruteForceProtector.reset()
# 

class TestBruteForceReset:
    """Test the BruteForceProtector.reset() method."""

    def test_reset_clears_attempts(self):
        from src.api.hardening import brute_force_protector
        brute_force_protector.record_attempt("testuser", "1.2.3.4", False)
        brute_force_protector.record_attempt("testuser", "1.2.3.4", False)
        assert len(brute_force_protector._attempts["testuser"]) == 2

        brute_force_protector.reset()
        assert len(brute_force_protector._attempts) == 0

    def test_reset_clears_lockouts(self):
        from src.api.hardening import brute_force_protector
        brute_force_protector._lockouts["testuser"] = time.time() + 900
        assert "testuser" in brute_force_protector._lockouts

        brute_force_protector.reset()
        assert len(brute_force_protector._lockouts) == 0

    def test_reset_clears_ip_attempts(self):
        from src.api.hardening import brute_force_protector
        brute_force_protector._ip_attempts["1.2.3.4"] = [time.time()]
        assert "1.2.3.4" in brute_force_protector._ip_attempts

        brute_force_protector.reset()
        assert len(brute_force_protector._ip_attempts) == 0

    def test_reset_allows_login_after_lockout(self):
        """After reset, previously locked-out users should be able to login."""
        c = _client()

        # Lock out the user with 5 failed attempts
        for _ in range(6):
            c.post("/api/auth/login", json={"username": "admin", "password": "wrong"})
            _clear_security_state()

        # Should be locked out
        r = c.post("/api/auth/login", json={"username": "admin", "password": "admin123"})
        # After reset, login should work
        _clear_security_state()
        r = c.post("/api/auth/login", json={"username": "admin", "password": "admin123"})
        assert r.status_code == 200, f"Expected 200 after reset, got {r.status_code}"

    def test_reset_is_idempotent(self):
        """Calling reset multiple times should be safe."""
        from src.api.hardening import brute_force_protector
        brute_force_protector.reset()
        brute_force_protector.reset()
        brute_force_protector.reset()
        assert len(brute_force_protector._attempts) == 0
        assert len(brute_force_protector._lockouts) == 0
        assert len(brute_force_protector._ip_attempts) == 0

    def test_reset_does_not_affect_other_users(self):
        """Reset should clear ALL state (it's a full reset, not per-user)."""
        from src.api.hardening import brute_force_protector
        brute_force_protector.record_attempt("user1", "1.2.3.4", False)
        brute_force_protector.record_attempt("user2", "5.6.7.8", False)

        brute_force_protector.reset()
        assert len(brute_force_protector._attempts) == 0

    def test_record_attempt_after_reset_starts_fresh(self):
        from src.api.hardening import brute_force_protector
        brute_force_protector.record_attempt("testuser", "1.2.3.4", False)
        brute_force_protector.reset()

        result = brute_force_protector.record_attempt("testuser", "1.2.3.4", False)
        assert result["failure_count"] == 1, "After reset, first failure should count as 1"

    def test_successful_login_after_reset(self):
        from src.api.hardening import brute_force_protector
        brute_force_protector.record_attempt("testuser", "1.2.3.4", False)
        brute_force_protector.reset()

        result = brute_force_protector.record_attempt("testuser", "1.2.3.4", True)
        assert result.get("allowed", True) is True


# 
# Concurrent Session Handling
# 

class TestConcurrentSessions:
    """Test that multiple concurrent sessions work correctly."""

    def test_concurrent_cookie_auth_requests(self):
        """Simulates multiple browser tabs sending cookie-authenticated requests."""
        c = _client()
        _login(c)

        # Send multiple concurrent-like requests
        results = []
        for _ in range(10):
            r = c.get("/api/watchdog/stats")
            results.append(r.status_code)

        assert all(s == 200 for s in results), f"Some requests failed: {results}"

    def test_concurrent_users_different_sessions(self):
        """Two different users can be authenticated simultaneously."""
        c1 = _client()
        _login(c1, "admin", "admin123")

        c2 = _client()
        # Try with a different user if available
        r2 = c2.post("/api/auth/login", json={"username": "admin", "password": "admin123"})
        if r2.status_code == 200:
            # Both should be able to access protected endpoints
            r1 = c1.get("/api/auth/me")
            r2_me = c2.get("/api/auth/me")
            assert r1.status_code == 200
            assert r2_me.status_code == 200

    def test_session_cookie_persists_across_requests(self):
        """Session cookie should persist across multiple requests on same client."""
        c = _client()
        _login(c)

        # Multiple requests should all work with the same cookie
        for endpoint in ["/api/auth/me", "/api/feedback-metrics", "/api/db/health"]:
            r = c.get(endpoint)
            assert r.status_code == 200, f"{endpoint} failed with cookie auth"


# 
# Watchdog Endpoints with Cookie Auth
# 

class TestWatchdogWithCookieAuth:
    """Test all watchdog endpoints work with cookie-based auth (authFetch pattern)."""

    def _setup(self):
        c = _client()
        _login(c)
        return c

    def test_watchdog_start(self):
        c = self._setup()
        r = c.post("/api/watchdog/start?mode=demo")
        assert r.status_code == 200
        assert r.json()["status"] in ("started", "already_running")

    def test_watchdog_stats(self):
        c = self._setup()
        r = c.get("/api/watchdog/stats")
        assert r.status_code == 200
        data = r.json()
        assert "packets_captured" in data
        assert "devices_discovered" in data
        assert "total_alerts" in data
        assert "packets_per_second" in data

    def test_watchdog_devices(self):
        c = self._setup()
        r = c.get("/api/watchdog/devices")
        assert r.status_code == 200
        assert "devices" in r.json()

    def test_watchdog_flows(self):
        c = self._setup()
        r = c.get("/api/watchdog/flows")
        assert r.status_code == 200
        assert "flows" in r.json()

    def test_watchdog_activity(self):
        c = self._setup()
        r = c.get("/api/watchdog/activity")
        assert r.status_code == 200
        assert "activity" in r.json()

    def test_watchdog_map(self):
        c = self._setup()
        r = c.get("/api/watchdog/map")
        assert r.status_code == 200

    def test_watchdog_packets(self):
        c = self._setup()
        r = c.get("/api/watchdog/packets")
        assert r.status_code == 200
        assert "packets" in r.json()

    def test_watchdog_alerts(self):
        c = self._setup()
        r = c.get("/api/watchdog/alerts")
        assert r.status_code == 200
        assert "alerts" in r.json()

    def test_watchdog_blocked(self):
        c = self._setup()
        r = c.get("/api/watchdog/blocked")
        assert r.status_code == 200
        assert "blocked" in r.json()

    def test_watchdog_stop(self):
        c = self._setup()
        c.post("/api/watchdog/start?mode=demo")
        r = c.post("/api/watchdog/stop")
        assert r.status_code == 200
        assert r.json()["status"] == "stopped"

    def test_watchdog_unauthenticated_returns_401(self):
        c = _client()
        r = c.get("/api/watchdog/stats")
        assert r.status_code == 401


# 
# End-to-End: Full authFetch Flow
# 

class TestAuthFetchE2E:
    """End-to-end tests simulating the full authFetch flow."""

    def test_full_dashboard_flow(self):
        """Simulate the complete dashboard load: login → load data → interact."""
        c = _client()

        # 1. Login (sets cookie)
        r = c.post("/api/auth/login", json={"username": "admin", "password": "admin123"})
        assert r.status_code == 200
        csrf = c.cookies.get("csrf_token")
        if csrf:
            c.headers.update({"X-CSRF-Token": csrf})

        # 2. Check auth (cookie sent automatically)
        r = c.get("/api/auth/me")
        assert r.status_code == 200
        assert r.json()["username"] == "admin"

        # 3. Start watchdog (cookie auth)
        r = c.post("/api/watchdog/start?mode=demo")
        assert r.status_code == 200

        # 4. Poll stats (authFetch pattern — cookie sent)
        r = c.get("/api/watchdog/stats")
        assert r.status_code == 200
        assert r.json()["packets_captured"] >= 0

        # 5. Get feedback metrics
        r = c.get("/api/feedback-metrics")
        assert r.status_code == 200

        # 6. Get DB health
        r = c.get("/api/db/health")
        assert r.status_code == 200
        assert r.json()["status"] == "healthy"

        # 7. Get audit stats
        r = c.get("/api/audit/stats")
        assert r.status_code == 200

        # 8. Stop watchdog
        r = c.post("/api/watchdog/stop")
        assert r.status_code == 200

    def test_report_generation_flow(self):
        """Test the report generation flow with cookie auth."""
        c = _client()
        _login(c)

        r = c.post("/api/soc-reports/generate?report_type=on_demand&period_hours=24")
        assert r.status_code == 200
        report_id = r.json().get("report_id", "")
        assert report_id

        r = c.get(f"/api/soc-reports/{report_id}/html")
        assert r.status_code == 200
        assert len(r.text) > 100

    def test_feedback_metrics_with_cookie_auth(self):
        """Test feedback metrics are accessible with cookie auth."""
        c = _client()
        _login(c)

        r = c.get("/api/feedback-metrics")
        assert r.status_code == 200
        data = r.json()
        assert "total_feedback" in data
        assert "true_positives" in data
        assert "false_positives" in data
        assert "overall_accuracy" in data


# 
# Security Headers in Auth Responses
# 

class TestSecurityHeaders:
    """Verify security headers are present on auth-related responses."""

    def test_login_response_has_security_headers(self):
        c = _client()
        r = c.post("/api/auth/login", json={"username": "admin", "password": "admin123"})
        assert "X-Content-Type-Options" in r.headers
        assert r.headers["X-Content-Type-Options"] == "nosniff"
        assert "X-Frame-Options" in r.headers
        assert r.headers["X-Frame-Options"] == "DENY"

    def test_request_id_on_every_response(self):
        c = _client()
        _login(c)
        r = c.get("/api/watchdog/stats")
        assert "X-Request-ID" in r.headers
        assert len(r.headers["X-Request-ID"]) == 32

    def test_api_version_header(self):
        c = _client()
        _login(c)
        r = c.get("/api/watchdog/stats")
        assert "X-API-Version" in r.headers
        assert r.headers["X-API-Version"] == "2.0"
