"""
SOC with AI - Metrics Endpoint API Key Authentication Tests

Tests:
  1. Unauthenticated access (open when no keys configured)
  2. Query parameter auth (?api_key=sk_live_...)
  3. Header auth (Authorization: Bearer sk_live_...)
  4. Session cookie auth (soc_session)
  5. Invalid key rejection (401)
  6. Revoked key rejection
  7. Prometheus scrape config includes api_key param
  8. Docker Compose passes API key env var

Usage:
    python -m pytest tests/test_monitoring_auth.py -v
"""
import time
from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient

prometheus_client = pytest.importorskip("prometheus_client")
psutil = pytest.importorskip("psutil")

from src.api.routes import app  # noqa: E402
from src.api.auth import auth_manager, Role  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]


# ── Fixtures ─────────────────────────────────────────────────────────

@pytest.fixture(autouse=True)
def _clean_api_keys():
    """Ensure clean API key state for each test."""
    # Save original state
    original_keys = dict(auth_manager._api_keys)
    original_bootstrap = getattr(auth_manager, '_bootstrap_key', None)
    original_users = dict(auth_manager._users)
    original_username_index = dict(auth_manager._username_index)
    yield
    # Restore original state
    auth_manager._api_keys = original_keys
    auth_manager._users = original_users
    auth_manager._username_index = original_username_index
    if original_bootstrap is not None:
        auth_manager._bootstrap_key = original_bootstrap


@pytest.fixture
def client():
    return TestClient(app)


@pytest.fixture
def api_key_pair():
    """Create a test API key and return (raw_key, key_obj)."""
    # Create a test user with a unique name
    import secrets
    username = f"metrics_tester_{secrets.token_hex(4)}"
    user, err = auth_manager.create_user(
        username, "testpass123", "Metrics Tester", Role.VIEWER
    )
    assert user is not None, f"Failed to create user: {err}"
    raw_key, key_obj, err = auth_manager.create_api_key(
        user.user_id, "Test metrics key"
    )
    assert err is None
    return raw_key, key_obj


# ── Open Access (No Keys Configured) ─────────────────────────────────

class TestMetricsOpenAccess:
    """When no API keys exist, the metrics endpoint should be open."""

    def test_open_when_no_keys(self, client):
        """Metrics endpoint returns 200 when no API keys are configured."""
        # Clear all API keys
        auth_manager._api_keys.clear()
        resp = client.get("/api/monitoring/metrics")
        assert resp.status_code == 200
        assert "soc_" in resp.text

    def test_open_when_empty_key_param(self, client):
        """Empty api_key param should still work when no keys exist."""
        auth_manager._api_keys.clear()
        resp = client.get("/api/monitoring/metrics?api_key=")
        assert resp.status_code == 200


# ── Query Parameter Auth ─────────────────────────────────────────────

class TestMetricsQueryParamAuth:
    """Test API key authentication via ?api_key= query parameter."""

    def test_valid_key_via_query_param(self, client, api_key_pair):
        raw_key, _ = api_key_pair
        resp = client.get(f"/api/monitoring/metrics?api_key={raw_key}")
        assert resp.status_code == 200
        assert "soc_" in resp.text

    def test_invalid_key_via_query_param(self, client, api_key_pair):
        resp = client.get("/api/monitoring/metrics?api_key=soc_invalid00000000000000000000000000000000")
        assert resp.status_code == 401
        data = resp.json()
        assert "Unauthorized" in data["error"]

    def test_missing_key_returns_401(self, client, api_key_pair):
        """When keys are configured but none provided, should return 401."""
        resp = client.get("/api/monitoring/metrics")
        assert resp.status_code == 401

    def test_wrong_prefix_rejected(self, client, api_key_pair):
        """Key must start with sk_live_."""
        resp = client.get("/api/monitoring/metrics?api_key=not_a_real_key")
        assert resp.status_code == 401

    def test_key_updates_last_used(self, client, api_key_pair):
        raw_key, key_obj = api_key_pair
        key_obj.last_used = None
        client.get(f"/api/monitoring/metrics?api_key={raw_key}")
        assert key_obj.last_used is not None


# ── Header Auth ──────────────────────────────────────────────────────

class TestMetricsHeaderAuth:
    """Test API key authentication via Authorization header."""

    def test_valid_key_via_header(self, client, api_key_pair):
        raw_key, _ = api_key_pair
        resp = client.get(
            "/api/monitoring/metrics",
            headers={"Authorization": f"Bearer {raw_key}"},
        )
        assert resp.status_code == 200
        assert "soc_" in resp.text

    def test_invalid_key_via_header(self, client, api_key_pair):
        resp = client.get(
            "/api/monitoring/metrics",
            headers={"Authorization": "Bearer soc_invalid00000000000000000000000000000000"},
        )
        assert resp.status_code == 401

    def test_malformed_header_rejected(self, client, api_key_pair):
        resp = client.get(
            "/api/monitoring/metrics",
            headers={"Authorization": "InvalidFormat"},
        )
        assert resp.status_code == 401


# ── Session Cookie Auth ──────────────────────────────────────────────

class TestMetricsSessionAuth:
    """Test that session cookies also work for the metrics endpoint."""

    def test_session_cookie_auth(self, client, api_key_pair):
        """Dashboard users with a session cookie can access /metrics."""
        import secrets
        username = f"session_tester_{secrets.token_hex(4)}"
        user, _ = auth_manager.create_user(
            username, "testpass123", "Session Tester", Role.ANALYST
        )
        session = auth_manager.create_session(user, "127.0.0.1")

        resp = client.get(
            "/api/monitoring/metrics",
            cookies={"soc_session": session.session_id},
        )
        assert resp.status_code == 200
        assert "soc_" in resp.text

    def test_expired_session_rejected(self, client, api_key_pair):
        """Expired sessions should not grant access."""
        import secrets
        username = f"expired_tester_{secrets.token_hex(4)}"
        user, _ = auth_manager.create_user(
            username, "testpass123", "Expired Tester", Role.ANALYST
        )
        session = auth_manager.create_session(user, "127.0.0.1")
        # Expire the session
        session.expires_at = time.time() - 100

        resp = client.get(
            "/api/monitoring/metrics",
            cookies={"soc_session": session.session_id},
        )
        assert resp.status_code == 401


# ── Revoked Key ──────────────────────────────────────────────────────

class TestMetricsRevokedKey:
    """Test that revoked API keys are rejected."""

    def test_revoked_key_returns_401(self, client, api_key_pair):
        raw_key, key_obj = api_key_pair
        # Revoke the key
        auth_manager.revoke_api_key(key_obj.key_id)

        resp = client.get(f"/api/monitoring/metrics?api_key={raw_key}")
        assert resp.status_code == 401


# ── Priority: Query Param > Header > Session ─────────────────────────

class TestAuthPriority:
    """Test that query param takes precedence over header."""

    def test_query_param_overrides_header(self, client):
        """If both query param and header are provided, query param wins."""
        import secrets
        username = f"priority_tester_{secrets.token_hex(4)}"
        user, _ = auth_manager.create_user(
            username, "testpass123", "Priority Tester", Role.VIEWER
        )
        raw_key1, _, _ = auth_manager.create_api_key(user.user_id, "Key 1")
        raw_key2, key_obj2, _ = auth_manager.create_api_key(user.user_id, "Key 2")
        # Revoke key2
        auth_manager.revoke_api_key(key_obj2.key_id)

        # Send valid key1 in query, revoked key2 in header
        resp = client.get(
            f"/api/monitoring/metrics?api_key={raw_key1}",
            headers={"Authorization": f"Bearer {raw_key2}"},
        )
        # Should succeed because query param (valid) takes precedence
        assert resp.status_code == 200


# ── Response Format ──────────────────────────────────────────────────

class TestMetricsResponseFormat:
    """Test that the response format is correct when authenticated."""

    def test_returns_prometheus_text_format(self, client, api_key_pair):
        raw_key, _ = api_key_pair
        resp = client.get(f"/api/monitoring/metrics?api_key={raw_key}")
        assert resp.status_code == 200
        assert resp.headers["content-type"].startswith("text/plain")
        assert "# HELP soc_" in resp.text
        assert "# TYPE soc_" in resp.text

    def test_401_returns_json(self, client, api_key_pair):
        resp = client.get("/api/monitoring/metrics")
        assert resp.status_code == 401
        assert resp.headers["content-type"].startswith("application/json")


# ── Prometheus Config ────────────────────────────────────────────────

class TestPrometheusConfig:
    """Verify Prometheus config includes API key parameter."""

    def test_scrape_config_has_api_key_param(self):
        with open(ROOT / "grafana" / "prometheus.yml") as f:
            data = yaml.safe_load(f)
        soc_job = next(
            s for s in data["scrape_configs"] if s["job_name"] == "soc-api"
        )
        params = soc_job.get("params", {})
        assert "api_key" in params
        assert "${SOC_PROMETHEUS_API_KEY}" in params["api_key"]


# ── Docker Compose ───────────────────────────────────────────────────

class TestDockerCompose:
    """Verify docker-compose passes the API key env var to Prometheus."""

    def test_prometheus_has_api_key_env(self):
        with open(ROOT / "docker-compose.monitoring.yml") as f:
            data = yaml.safe_load(f)
        prom = data["services"]["prometheus"]
        env = prom.get("environment", [])
        env_str = " ".join(str(e) for e in env)
        assert "SOC_PROMETHEUS_API_KEY" in env_str


# ── Error Response Shape ─────────────────────────────────────────────

class TestErrorResponse:
    """Verify the 401 error response doesn't leak the API key."""

    def test_error_no_key_leak(self, client, api_key_pair):
        resp = client.get("/api/monitoring/metrics?api_key=soc_invalidabcdef1234567890")
        assert resp.status_code == 401
        body = resp.json()
        # The key itself should not appear in the error
        assert "abcdef1234567890" not in str(body)
        assert "error" in body
        assert "message" in body

    def test_error_includes_auth_hint(self, client, api_key_pair):
        resp = client.get("/api/monitoring/metrics")
        assert resp.status_code == 401
        body = resp.json()
        assert "api_key" in body["message"].lower() or "bearer" in body["message"].lower()
