"""Comprehensive tests for watchdog polling, auth flow, and admin action endpoints.

Covers:
  - Watchdog: start/stop, stats polling, devices, device detail, flows, activity,
              map topology, blocked IPs, packets, alerts, ack, block/unblock/quarantine
  - Auth flow: login, logout, session, /me, users CRUD, API keys, permissions,
               2FA setup/verify/disable, password change/strength
  - Admin: check privileges, elevate, install-npcap instructions
"""

from __future__ import annotations

import time
import pytest
from unittest.mock import patch, MagicMock

#  Security state reset 
# All singletons that accumulate state across tests need clearing.
try:
    from src.api.hardening import ip_blacklister, brute_force_protector
    from src.api.security import rate_limiter as _http_rate_limiter

    def _clear_security_state():
        """Reset all security singletons so each test starts fresh."""
        # IP blacklist
        ip_blacklister._blacklist.clear()
        ip_blacklister._manual_blacklist.clear()
        ip_blacklister._suspicious.clear()
        ip_blacklister._blocked_until.clear()
        # Brute force — use reset() to clear all state atomically
        if hasattr(brute_force_protector, 'reset'):
            brute_force_protector.reset()
        else:
            if hasattr(brute_force_protector, '_attempts'):
                brute_force_protector._attempts.clear()
            if hasattr(brute_force_protector, '_lockouts'):
                brute_force_protector._lockouts.clear()
            if hasattr(brute_force_protector, '_ip_attempts'):
                brute_force_protector._ip_attempts.clear()
        # HTTP rate limiter (200 req/min fills fast in tests)
        if hasattr(_http_rate_limiter, '_requests'):
            _http_rate_limiter._requests.clear()
except ImportError:
    def _clear_security_state():
        pass


@pytest.fixture(autouse=True)
def _reset_security():
    """Automatically clear security state before every single test."""
    _clear_security_state()
    yield
    _clear_security_state()


# Module-level setup runs after all functions are defined (see bottom of file)


# 
# Helpers
# 

def _client():
    """Get a fresh TestClient and clear security state to avoid IP blacklisting."""
    _clear_security_state()
    from fastapi.testclient import TestClient
    from src.api.routes import app
    return TestClient(app)


def _ensure_users(client):
    """Create viewer and analyst test users if they don't exist."""
    _clear_security_state()
    # Login as admin to create other users
    r = client.post("/api/auth/login", json={"username": "admin", "password": "admin123"})
    if r.status_code != 200:
        return  # Can't create users without admin
    token = r.json().get("session_token", r.json().get("token", ""))
    if not token and "soc_session" in client.cookies:
        token = client.cookies["soc_session"]
    if not token:
        return
    headers = _auth_headers(token)
    for username, password, role in [
        ("viewer", "viewer123", "viewer"),
        ("analyst", "analyst123", "analyst"),
    ]:
        # Try to login first — if it works, user already exists
        _clear_security_state()
        r = client.post("/api/auth/login", json={"username": username, "password": password})
        if r.status_code != 200:
            _clear_security_state()
            client.post("/api/auth/users", json={
                "username": username,
                "password": password,
                "role": role
            }, headers=headers)


def _login(client, username="admin", password="admin123"):
    """Login and return the session token (from JSON or cookie)."""
    r = client.post("/api/auth/login", json={"username": username, "password": password})
    assert r.status_code == 200, f"Login failed: {r.status_code} {r.text[:200]}"
    data = r.json()
    token = data.get("session_token", data.get("token", ""))
    # If token not in JSON, try to get from cookie
    if not token and "soc_session" in client.cookies:
        token = client.cookies["soc_session"]
    return token


def _auth_headers(token):
    """Build Authorization header from token."""
    return {"Authorization": f"Bearer {token}"} if token else {}


# 
# AUTH FLOW TESTS
# 

class TestAuthLogin:
    """Test POST /api/auth/login."""

    def test_login_admin_success(self):
        c = _client()
        r = c.post("/api/auth/login", json={"username": "admin", "password": "admin123"})
        assert r.status_code == 200
        data = r.json()
        assert data.get("status") == "ok" or "session_token" in data or "token" in data

    def test_login_wrong_password(self):
        c = _client()
        r = c.post("/api/auth/login", json={"username": "admin", "password": "wrong"})
        assert r.status_code in (401, 403, 422)

    def test_login_nonexistent_user(self):
        c = _client()
        r = c.post("/api/auth/login", json={"username": "nonexistent_xyz", "password": "x"})
        assert r.status_code in (401, 403, 422)

    def test_login_empty_body(self):
        c = _client()
        r = c.post("/api/auth/login", json={})
        assert r.status_code in (400, 422)

    def test_login_returns_session_token(self):
        c = _client()
        r = c.post("/api/auth/login", json={"username": "admin", "password": "admin123"})
        data = r.json()
        assert data.get("status") == "ok" or "session_token" in data or "token" in data
        # Token is in the cookie
        assert "soc_session" in c.cookies

    def test_login_sets_cookie(self):
        c = _client()
        r = c.post("/api/auth/login", json={"username": "admin", "password": "admin123"})
        assert r.status_code == 200
        assert "soc_session" in c.cookies

    def test_login_multiple_sessions(self):
        c = _client()
        r1 = c.post("/api/auth/login", json={"username": "admin", "password": "admin123"})
        r2 = c.post("/api/auth/login", json={"username": "admin", "password": "admin123"})
        assert r1.status_code == 200
        assert r2.status_code == 200

    def test_login_viewer_role(self):
        c = _client()
        r = c.post("/api/auth/login", json={"username": "viewer", "password": "viewer123"})
        assert r.status_code == 200

    def test_login_analyst_role(self):
        c = _client()
        r = c.post("/api/auth/login", json={"username": "analyst", "password": "analyst123"})
        assert r.status_code == 200


class TestAuthLogout:
    """Test POST /api/auth/logout."""

    def test_logout_clears_session(self):
        c = _client()
        token = _login(c)
        r = c.post("/api/auth/logout", headers=_auth_headers(token))
        assert r.status_code == 200

    def test_logout_without_auth(self):
        c = _client()
        r = c.post("/api/auth/logout")
        # Should succeed (graceful) or return 401
        assert r.status_code in (200, 401)

    def test_logout_invalidates_token(self):
        c = _client()
        token = _login(c)
        c.post("/api/auth/logout", headers=_auth_headers(token))
        # After logout, token should not work for protected endpoints
        r = c.get("/api/auth/me", headers=_auth_headers(token))
        assert r.status_code == 401


class TestAuthMe:
    """Test GET /api/auth/me."""

    def test_me_returns_user_info(self):
        c = _client()
        token = _login(c)
        r = c.get("/api/auth/me", headers=_auth_headers(token))
        assert r.status_code == 200
        data = r.json()
        assert data.get("username") == "admin"

    def test_me_returns_role(self):
        c = _client()
        token = _login(c)
        r = c.get("/api/auth/me", headers=_auth_headers(token))
        data = r.json()
        assert "role" in data

    def test_me_unauthenticated(self):
        c = _client()
        r = c.get("/api/auth/me")
        assert r.status_code == 401

    def test_me_invalid_token(self):
        c = _client()
        r = c.get("/api/auth/me", headers={"Authorization": "Bearer invalid_token_xyz"})
        assert r.status_code == 401


class TestAuthUsers:
    """Test user management endpoints."""

    def test_list_users_as_admin(self):
        c = _client()
        token = _login(c)
        r = c.get("/api/auth/users", headers=_auth_headers(token))
        assert r.status_code == 200
        data = r.json()
        assert "users" in data
        assert len(data["users"]) >= 1

    def test_list_users_unauthenticated(self):
        c = _client()
        r = c.get("/api/auth/users")
        assert r.status_code in (401, 403), f"Expected 401/403, got {r.status_code}"

    def test_create_user_as_admin(self):
        c = _client()
        token = _login(c)
        r = c.post("/api/auth/users", json={
            "username": "test_analyst_new",
            "password": "TestPass123!",
            "role": "analyst"
        }, headers=_auth_headers(token))
        assert r.status_code in (200, 201)

    def test_create_user_duplicate(self):
        c = _client()
        token = _login(c)
        # Create first
        c.post("/api/auth/users", json={
            "username": "test_dup_user",
            "password": "TestPass123!",
            "role": "analyst"
        }, headers=_auth_headers(token))
        # Try duplicate
        r = c.post("/api/auth/users", json={
            "username": "test_dup_user",
            "password": "TestPass123!",
            "role": "analyst"
        }, headers=_auth_headers(token))
        assert r.status_code in (400, 409, 422)

    def test_create_user_as_viewer_forbidden(self):
        c = _client()
        token = _login(c, "viewer", "viewer123")
        r = c.post("/api/auth/users", json={
            "username": "should_not_exist",
            "password": "TestPass123!",
            "role": "analyst"
        }, headers=_auth_headers(token))
        assert r.status_code in (401, 403), f"Expected 401/403, got {r.status_code}"


class TestAuthAPIKeys:
    """Test API key management."""

    def test_create_api_key(self):
        c = _client()
        token = _login(c)
        r = c.post("/api/auth/keys", json={"name": "test-key"}, headers=_auth_headers(token))
        assert r.status_code in (200, 201)
        data = r.json()
        assert "key" in data or "api_key" in data

    def test_list_api_keys(self):
        c = _client()
        token = _login(c)
        # Create a key first
        c.post("/api/auth/keys", json={"name": "list-test"}, headers=_auth_headers(token))
        r = c.get("/api/auth/keys", headers=_auth_headers(token))
        assert r.status_code == 200
        data = r.json()
        assert "keys" in data

    def test_delete_api_key(self):
        c = _client()
        token = _login(c)
        # Create a key
        r1 = c.post("/api/auth/keys", json={"name": "del-test"}, headers=_auth_headers(token))
        data = r1.json()
        key_id = data.get("id", data.get("key_id", ""))
        if key_id:
            r2 = c.delete(f"/api/auth/keys/{key_id}", headers=_auth_headers(token))
            assert r2.status_code in (200, 204)

    def test_api_keys_unauthenticated(self):
        c = _client()
        r = c.get("/api/auth/keys")
        assert r.status_code == 401


class TestAuthPermissions:
    """Test permission checking."""

    def test_permissions_endpoint(self):
        c = _client()
        r = c.get("/api/auth/permissions")
        assert r.status_code == 200
        data = r.json()
        assert "admin" in data or "superadmin" in data

    def test_admin_has_manage_users(self):
        c = _client()
        token = _login(c)
        r = c.get("/api/auth/me", headers=_auth_headers(token))
        data = r.json()
        # Admin should have the admin role
        assert data.get("role") in ("admin", "superadmin")


class TestAuthPassword:
    """Test password operations."""

    def test_password_strength_check(self):
        c = _client()
        r = c.get("/api/auth/password/strength?password=StrongP@ss123")
        assert r.status_code == 200
        data = r.json()
        assert "score" in data or "strength" in data

    def test_password_change(self):
        c = _client()
        token = _login(c)
        r = c.post("/api/auth/password", json={
            "current_password": "admin123",
            "new_password": "NewSecureP@ss1"
        }, headers=_auth_headers(token))
        assert r.status_code in (200, 400, 422)
        # Always restore admin password via direct auth_manager access
        try:
            from src.api.auth import auth_manager as _am
            admin_uid = _am._username_index.get("admin")
            if admin_uid and r.status_code == 200:
                user = _am.get_user(admin_uid)
                if user:
                    import secrets as _s
                    salt = _s.token_hex(16)
                    user.salt = salt
                    from src.api.auth import _hash_password
                    user.password_hash = _hash_password("admin123", salt)
        except Exception:
            pass  # Best-effort restore


class TestAuth2FA:
    """Test two-factor authentication endpoints."""

    def test_2fa_status(self):
        c = _client()
        token = _login(c)
        r = c.get("/api/auth/2fa/status", headers=_auth_headers(token))
        assert r.status_code == 200
        assert "enabled" in r.json()

    def test_2fa_setup(self):
        c = _client()
        token = _login(c)
        r = c.post("/api/auth/2fa/setup", headers=_auth_headers(token))
        assert r.status_code == 200
        data = r.json()
        assert "secret" in data or "otpauth_url" in data or "backup_codes" in data

    def test_2fa_unauthenticated(self):
        c = _client()
        r = c.get("/api/auth/2fa/status")
        assert r.status_code == 401


# 
# WATCHDOG POLLING TESTS
# 

class TestWatchdogStartStop:
    """Test POST /api/watchdog/start and /api/watchdog/stop."""

    def test_start_demo_mode(self):
        c = _client()
        token = _login(c)
        r = c.post("/api/watchdog/start?mode=demo", headers=_auth_headers(token))
        assert r.status_code == 200
        data = r.json()
        assert data.get("status") in ("started", "already_running")

    def test_start_requires_admin(self):
        c = _client()
        token = _login(c, "viewer", "viewer123")
        r = c.post("/api/watchdog/start?mode=demo", headers=_auth_headers(token))
        assert r.status_code == 403

    def test_stop(self):
        c = _client()
        token = _login(c)
        c.post("/api/watchdog/start?mode=demo", headers=_auth_headers(token))
        r = c.post("/api/watchdog/stop", headers=_auth_headers(token))
        assert r.status_code == 200

    def test_stop_unauthenticated(self):
        c = _client()
        r = c.post("/api/watchdog/stop")
        assert r.status_code == 401

    def test_start_unauthenticated(self):
        c = _client()
        r = c.post("/api/watchdog/start?mode=demo")
        assert r.status_code == 401


class TestWatchdogStats:
    """Test GET /api/watchdog/stats — the main polling endpoint."""

    def test_stats_returns_200(self):
        c = _client()
        token = _login(c)
        r = c.get("/api/watchdog/stats", headers=_auth_headers(token))
        assert r.status_code == 200

    def test_stats_has_required_fields(self):
        c = _client()
        token = _login(c)
        r = c.get("/api/watchdog/stats", headers=_auth_headers(token))
        data = r.json()
        required = ["mode", "packets_captured", "packets_per_second", "devices_discovered"]
        for field in required:
            assert field in data, f"Missing field: {field}"

    def test_stats_types(self):
        c = _client()
        token = _login(c)
        r = c.get("/api/watchdog/stats", headers=_auth_headers(token))
        data = r.json()
        assert isinstance(data["packets_captured"], int)
        assert isinstance(data["packets_per_second"], (int, float))
        assert isinstance(data["devices_discovered"], int)
        assert isinstance(data["total_alerts"], int)

    def test_stats_after_start(self):
        c = _client()
        token = _login(c)
        c.post("/api/watchdog/start?mode=demo", headers=_auth_headers(token))
        time.sleep(1)
        r = c.get("/api/watchdog/stats", headers=_auth_headers(token))
        data = r.json()
        assert data["packets_captured"] > 0, "Should have captured packets after demo start"
        assert data["devices_discovered"] >= 1, "Should have discovered devices"

    def test_stats_unauthenticated(self):
        c = _client()
        r = c.get("/api/watchdog/stats")
        assert r.status_code == 401


class TestWatchdogDevices:
    """Test GET /api/watchdog/devices."""

    def test_devices_returns_list(self):
        c = _client()
        token = _login(c)
        c.post("/api/watchdog/start?mode=demo", headers=_auth_headers(token))
        time.sleep(1)
        r = c.get("/api/watchdog/devices", headers=_auth_headers(token))
        assert r.status_code == 200
        data = r.json()
        assert "devices" in data
        assert isinstance(data["devices"], list)

    def test_devices_after_demo_has_entries(self):
        c = _client()
        token = _login(c)
        c.post("/api/watchdog/start?mode=demo", headers=_auth_headers(token))
        time.sleep(1)
        r = c.get("/api/watchdog/devices", headers=_auth_headers(token))
        devices = r.json()["devices"]
        assert len(devices) >= 1, "Demo mode should discover devices"

    def test_devices_have_required_fields(self):
        c = _client()
        token = _login(c)
        c.post("/api/watchdog/start?mode=demo", headers=_auth_headers(token))
        time.sleep(1)
        r = c.get("/api/watchdog/devices", headers=_auth_headers(token))
        devices = r.json()["devices"]
        if devices:
            d = devices[0]
            assert "ip" in d or "ip_address" in d
            assert "state" in d or "status" in d

    def test_devices_filter_by_state(self):
        c = _client()
        token = _login(c)
        c.post("/api/watchdog/start?mode=demo", headers=_auth_headers(token))
        time.sleep(1)
        r = c.get("/api/watchdog/devices?state=online", headers=_auth_headers(token))
        assert r.status_code == 200

    def test_devices_unauthenticated(self):
        c = _client()
        r = c.get("/api/watchdog/devices")
        assert r.status_code == 401


class TestWatchdogDeviceDetail:
    """Test GET /api/watchdog/device/{ip}."""

    def test_device_detail_nonexistent(self):
        c = _client()
        token = _login(c)
        r = c.get("/api/watchdog/device/192.168.1.999", headers=_auth_headers(token))
        assert r.status_code in (200, 404)

    def test_device_detail_unauthenticated(self):
        c = _client()
        r = c.get("/api/watchdog/device/192.168.1.1")
        assert r.status_code == 401


class TestWatchdogFlows:
    """Test GET /api/watchdog/flows."""

    def test_flows_returns_list(self):
        c = _client()
        token = _login(c)
        c.post("/api/watchdog/start?mode=demo", headers=_auth_headers(token))
        time.sleep(2)
        r = c.get("/api/watchdog/flows", headers=_auth_headers(token))
        assert r.status_code == 200
        data = r.json()
        assert "flows" in data

    def test_flows_have_direction(self):
        c = _client()
        token = _login(c)
        c.post("/api/watchdog/start?mode=demo", headers=_auth_headers(token))
        time.sleep(2)
        r = c.get("/api/watchdog/flows?limit=5", headers=_auth_headers(token))
        flows = r.json()["flows"]
        for f in flows:
            assert "src_ip" in f or "sender" in f, "Flow should have source"

    def test_flows_unauthenticated(self):
        c = _client()
        r = c.get("/api/watchdog/flows")
        assert r.status_code == 401


class TestWatchdogActivity:
    """Test GET /api/watchdog/activity."""

    def test_activity_returns_list(self):
        c = _client()
        token = _login(c)
        c.post("/api/watchdog/start?mode=demo", headers=_auth_headers(token))
        time.sleep(2)
        r = c.get("/api/watchdog/activity?limit=10", headers=_auth_headers(token))
        assert r.status_code == 200
        data = r.json()
        assert "activity" in data

    def test_activity_has_types(self):
        c = _client()
        token = _login(c)
        c.post("/api/watchdog/start?mode=demo", headers=_auth_headers(token))
        time.sleep(2)
        r = c.get("/api/watchdog/activity?limit=5", headers=_auth_headers(token))
        activities = r.json()["activity"]
        for a in activities:
            assert "activity_type" in a or "type" in a

    def test_activity_limit(self):
        c = _client()
        token = _login(c)
        c.post("/api/watchdog/start?mode=demo", headers=_auth_headers(token))
        time.sleep(1)
        r = c.get("/api/watchdog/activity?limit=3", headers=_auth_headers(token))
        activities = r.json()["activity"]
        assert len(activities) <= 3

    def test_activity_unauthenticated(self):
        c = _client()
        r = c.get("/api/watchdog/activity")
        assert r.status_code == 401


class TestWatchdogMap:
    """Test GET /api/watchdog/map — network topology."""

    def test_map_returns_data(self):
        c = _client()
        token = _login(c)
        c.post("/api/watchdog/start?mode=demo", headers=_auth_headers(token))
        time.sleep(1)
        r = c.get("/api/watchdog/map", headers=_auth_headers(token))
        assert r.status_code == 200

    def test_map_has_nodes(self):
        c = _client()
        token = _login(c)
        c.post("/api/watchdog/start?mode=demo", headers=_auth_headers(token))
        time.sleep(1)
        r = c.get("/api/watchdog/map", headers=_auth_headers(token))
        data = r.json()
        # Should have nodes or devices
        has_nodes = "nodes" in data or "devices" in data or "links" in data
        assert has_nodes, f"Map should have nodes/devices/links, got: {list(data.keys())}"

    def test_map_unauthenticated(self):
        c = _client()
        r = c.get("/api/watchdog/map")
        assert r.status_code == 401


class TestWatchdogPackets:
    """Test GET /api/watchdog/packets."""

    def test_packets_returns_list(self):
        c = _client()
        token = _login(c)
        c.post("/api/watchdog/start?mode=demo", headers=_auth_headers(token))
        time.sleep(2)
        r = c.get("/api/watchdog/packets?limit=5", headers=_auth_headers(token))
        assert r.status_code == 200
        data = r.json()
        assert "packets" in data

    def test_packets_threats_only(self):
        c = _client()
        token = _login(c)
        c.post("/api/watchdog/start?mode=demo", headers=_auth_headers(token))
        time.sleep(2)
        r = c.get("/api/watchdog/packets?limit=5&threats_only=true", headers=_auth_headers(token))
        assert r.status_code == 200

    def test_packets_unauthenticated(self):
        c = _client()
        r = c.get("/api/watchdog/packets")
        assert r.status_code == 401


class TestWatchdogAlerts:
    """Test GET /api/watchdog/alerts."""

    def test_alerts_returns_list(self):
        c = _client()
        token = _login(c)
        c.post("/api/watchdog/start?mode=demo", headers=_auth_headers(token))
        time.sleep(2)
        r = c.get("/api/watchdog/alerts", headers=_auth_headers(token))
        assert r.status_code == 200
        data = r.json()
        assert "alerts" in data

    def test_alerts_filter_by_severity(self):
        c = _client()
        token = _login(c)
        c.post("/api/watchdog/start?mode=demo", headers=_auth_headers(token))
        time.sleep(2)
        r = c.get("/api/watchdog/alerts?severity=critical", headers=_auth_headers(token))
        assert r.status_code == 200

    def test_alerts_acknowledge(self):
        c = _client()
        token = _login(c)
        c.post("/api/watchdog/start?mode=demo", headers=_auth_headers(token))
        time.sleep(2)
        # Get alerts
        r = c.get("/api/watchdog/alerts?limit=1", headers=_auth_headers(token))
        alerts = r.json()["alerts"]
        if alerts:
            alert_id = alerts[0].get("alert_id", alerts[0].get("id", ""))
            if alert_id:
                r2 = c.post(f"/api/watchdog/alert/{alert_id}/ack", headers=_auth_headers(token))
                assert r2.status_code == 200

    def test_alerts_unauthenticated(self):
        c = _client()
        r = c.get("/api/watchdog/alerts")
        assert r.status_code == 401


class TestWatchdogBlocked:
    """Test GET /api/watchdog/blocked."""

    def test_blocked_returns_list(self):
        c = _client()
        token = _login(c)
        r = c.get("/api/watchdog/blocked", headers=_auth_headers(token))
        assert r.status_code == 200
        data = r.json()
        assert "blocked" in data

    def test_blocked_unauthenticated(self):
        c = _client()
        r = c.get("/api/watchdog/blocked")
        assert r.status_code == 401


class TestWatchdogDeviceActions:
    """Test device block/unblock/quarantine actions."""

    def test_block_device(self):
        c = _client()
        token = _login(c)
        c.post("/api/watchdog/start?mode=demo", headers=_auth_headers(token))
        time.sleep(1)
        r = c.post("/api/watchdog/device/192.168.1.99/block", headers=_auth_headers(token))
        assert r.status_code in (200, 404)

    def test_unblock_device(self):
        c = _client()
        token = _login(c)
        c.post("/api/watchdog/start?mode=demo", headers=_auth_headers(token))
        time.sleep(1)
        # Block first
        c.post("/api/watchdog/device/192.168.1.99/block", headers=_auth_headers(token))
        r = c.post("/api/watchdog/device/192.168.1.99/unblock", headers=_auth_headers(token))
        assert r.status_code in (200, 404)

    def test_quarantine_device(self):
        c = _client()
        token = _login(c)
        c.post("/api/watchdog/start?mode=demo", headers=_auth_headers(token))
        time.sleep(1)
        r = c.post("/api/watchdog/device/192.168.1.99/quarantine", headers=_auth_headers(token))
        assert r.status_code in (200, 403, 404)

    def test_block_requires_admin(self):
        c = _client()
        token = _login(c, "viewer", "viewer123")
        r = c.post("/api/watchdog/device/192.168.1.99/block", headers=_auth_headers(token))
        assert r.status_code == 403

    def test_block_unauthenticated(self):
        c = _client()
        r = c.post("/api/watchdog/device/192.168.1.99/block")
        assert r.status_code == 401


# 
# ADMIN ACTION TESTS
# 

class TestAdminCheck:
    """Test GET /api/admin/check — public endpoint."""

    def test_check_returns_200(self):
        c = _client()
        r = c.get("/api/admin/check")
        assert r.status_code == 200

    def test_check_has_required_fields(self):
        c = _client()
        r = c.get("/api/admin/check")
        data = r.json()
        required = ["is_admin", "capture_mode", "os", "instructions"]
        for field in required:
            assert field in data, f"Missing field: {field}"

    def test_check_is_admin_boolean(self):
        c = _client()
        r = c.get("/api/admin/check")
        assert isinstance(r.json()["is_admin"], bool)

    def test_check_capture_mode_valid(self):
        c = _client()
        r = c.get("/api/admin/check")
        assert r.json()["capture_mode"] in ("live", "demo")

    def test_check_os_string(self):
        c = _client()
        r = c.get("/api/admin/check")
        assert r.json()["os"] in ("Windows", "Linux", "Darwin")

    def test_check_works_without_auth(self):
        c = _client()
        r = c.get("/api/admin/check")
        assert r.status_code == 200  # Public endpoint

    def test_check_npcap_fields(self):
        c = _client()
        r = c.get("/api/admin/check")
        data = r.json()
        assert isinstance(data.get("npcap_installed", False), bool)
        assert isinstance(data.get("wpcap_dll", False), bool)

    def test_check_live_mode_no_instructions(self):
        c = _client()
        r = c.get("/api/admin/check")
        data = r.json()
        if data["can_capture_live"]:
            assert data["instructions"] == ""

    def test_check_demo_mode_has_instructions(self):
        c = _client()
        r = c.get("/api/admin/check")
        data = r.json()
        if not data["can_capture_live"]:
            assert len(data["instructions"]) > 0


class TestAdminElevate:
    """Test POST /api/admin/elevate — public endpoint."""

    def test_elevate_returns_200(self):
        c = _client()
        r = c.post("/api/admin/elevate")
        assert r.status_code == 200

    def test_elevate_has_status(self):
        c = _client()
        r = c.post("/api/admin/elevate")
        data = r.json()
        assert "status" in data
        assert data["status"] in ("already_admin", "elevated", "elevating", "error", "unsupported")

    def test_elevate_works_without_auth(self):
        c = _client()
        r = c.post("/api/admin/elevate")
        assert r.status_code == 200  # Public


class TestAdminInstallNpcap:
    """Test POST /api/admin/install-npcap — public endpoint."""

    def test_install_npcap_returns_200(self):
        c = _client()
        r = c.post("/api/admin/install-npcap")
        assert r.status_code == 200

    def test_install_npcap_has_status(self):
        c = _client()
        r = c.post("/api/admin/install-npcap")
        data = r.json()
        assert data["status"] in ("instructions", "not_needed")

    def test_install_npcap_works_without_auth(self):
        c = _client()
        r = c.post("/api/admin/install-npcap")
        assert r.status_code == 200  # Public

    def test_install_npcap_windows_has_steps(self):
        import platform
        c = _client()
        r = c.post("/api/admin/install-npcap")
        data = r.json()
        if platform.system() == "Windows":
            assert data["status"] == "instructions"
            assert "steps" in data
            assert len(data["steps"]) >= 3
            assert "download_url" in data


# 
# END-TO-END WORKFLOW TESTS
# 

class TestFullWatchdogWorkflow:
    """Test the complete watchdog lifecycle: start → poll → action → stop."""

    def test_full_lifecycle(self):
        c = _client()
        token = _login(c)
        h = _auth_headers(token)

        # Step 1: Check initial stats (should be stopped or idle)
        r = c.get("/api/watchdog/stats", headers=h)
        assert r.status_code == 200

        # Step 2: Start watchdog in demo mode
        r = c.post("/api/watchdog/start?mode=demo", headers=h)
        assert r.status_code == 200

        # Step 3: Poll stats until packets appear
        for _ in range(10):
            time.sleep(0.5)
            r = c.get("/api/watchdog/stats", headers=h)
            if r.json()["packets_captured"] > 0:
                break
        assert r.json()["packets_captured"] > 0, "Should capture packets in demo mode"

        # Step 4: Check devices
        r = c.get("/api/watchdog/devices", headers=h)
        assert r.status_code == 200
        assert len(r.json()["devices"]) >= 1

        # Step 5: Check activity
        r = c.get("/api/watchdog/activity?limit=5", headers=h)
        assert r.status_code == 200

        # Step 6: Check flows
        r = c.get("/api/watchdog/flows?limit=5", headers=h)
        assert r.status_code == 200

        # Step 7: Check topology map
        r = c.get("/api/watchdog/map", headers=h)
        assert r.status_code == 200

        # Step 8: Check packets
        r = c.get("/api/watchdog/packets?limit=5", headers=h)
        assert r.status_code == 200

        # Step 9: Check blocked list
        r = c.get("/api/watchdog/blocked", headers=h)
        assert r.status_code == 200

        # Step 10: Stop watchdog
        r = c.post("/api/watchdog/stop", headers=h)
        assert r.status_code == 200

        # Step 11: Verify stopped
        r = c.get("/api/watchdog/stats", headers=h)
        data = r.json()
        assert data["mode"] == "stopped" or data.get("running") is False


class TestAuthToWatchdogPipeline:
    """Test: login → start watchdog → poll → feedback → stop."""

    def test_auth_then_watchdog(self):
        c = _client()

        # Login
        token = _login(c)
        h = _auth_headers(token)

        # Verify identity
        r = c.get("/api/auth/me", headers=h)
        assert r.json()["username"] == "admin"

        # Start watchdog
        r = c.post("/api/watchdog/start?mode=demo", headers=h)
        assert r.status_code == 200

        # Poll until data available
        time.sleep(2)

        # Get stats
        r = c.get("/api/watchdog/stats", headers=h)
        stats = r.json()
        assert stats["packets_captured"] > 0

        # Get devices
        r = c.get("/api/watchdog/devices", headers=h)
        devices = r.json()["devices"]
        assert len(devices) >= 1

        # Try to block a device
        if devices:
            ip = devices[0].get("ip", devices[0].get("ip_address", ""))
            if ip:
                r = c.post(f"/api/watchdog/device/{ip}/block", headers=h)
                # Should succeed (admin) or return 404 if device not in blockable state
                assert r.status_code in (200, 404)

        # Stop
        c.post("/api/watchdog/stop", headers=h)


class TestAuthRoleEnforcement:
    """Test that role-based access control works across all endpoints."""

    def test_viewer_cannot_start_watchdog(self):
        c = _client()
        token = _login(c, "viewer", "viewer123")
        r = c.post("/api/watchdog/start?mode=demo", headers=_auth_headers(token))
        assert r.status_code == 403

    def test_viewer_cannot_block_device(self):
        c = _client()
        token = _login(c, "viewer", "viewer123")
        r = c.post("/api/watchdog/device/192.168.1.1/block", headers=_auth_headers(token))
        assert r.status_code == 403

    def test_viewer_can_read_stats(self):
        c = _client()
        token = _login(c, "viewer", "viewer123")
        r = c.get("/api/watchdog/stats", headers=_auth_headers(token))
        assert r.status_code == 200

    def test_viewer_can_read_devices(self):
        c = _client()
        token = _login(c, "viewer", "viewer123")
        r = c.get("/api/watchdog/devices", headers=_auth_headers(token))
        assert r.status_code == 200

    def test_analyst_can_read_but_not_start(self):
        c = _client()
        token = _login(c, "analyst", "analyst123")
        # Can read
        r = c.get("/api/watchdog/stats", headers=_auth_headers(token))
        assert r.status_code == 200
        # Cannot start (admin only)
        r = c.post("/api/watchdog/start?mode=demo", headers=_auth_headers(token))
        assert r.status_code == 403


# Module-level user setup — runs once at import time
try:
    _clear_security_state()
    from fastapi.testclient import TestClient as _TC
    from src.api.routes import app as _app
    _uc = _TC(_app)
    _ur = _uc.post("/api/auth/login", json={"username": "admin", "password": "admin123"})
    if _ur.status_code == 200:
        _ut = _ur.json().get("session_token", _ur.json().get("token", ""))
        if not _ut and "soc_session" in _uc.cookies:
            _ut = _uc.cookies["soc_session"]
        if _ut:
            _uh = _auth_headers(_ut)
            for _un, _up, _ur2 in [("viewer", "viewer123", "viewer"), ("analyst", "analyst123", "analyst")]:
                _clear_security_state()
                _lr = _uc.post("/api/auth/login", json={"username": _un, "password": _up})
                if _lr.status_code != 200:
                    _clear_security_state()
                    _uc.post("/api/auth/users", json={"username": _un, "password": _up, "role": _ur2}, headers=_uh)
    del _TC, _app, _uc, _ur, _ut, _uh, _un, _up, _ur2, _lr
except Exception:
    pass
