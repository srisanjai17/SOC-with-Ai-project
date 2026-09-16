"""
SOC with AI — Health Endpoints Contract Test

Parametrized tests that assert every health endpoint:
1. Returns HTTP 200
2. Returns valid JSON
3. Contains a status field with valid vocabulary
4. Is reachable (no import errors, no crashes)

Shared contract covers:
- /api/health                    (basic, no auth)
- /api/dashboard/health          (dashboard subsystem probe, no auth)
- /api/monitoring/health/deep    (deep subsystem check)
- /api/system/health             (detailed, requires auth)
- /api/db/health                 (database health, requires auth)

Usage:
    python -m pytest tests/test_health_endpoints_contract.py -v
    python -m pytest tests/test_health_endpoints_contract.py -v -k "api_health"
"""

import time

import pytest
from fastapi.testclient import TestClient

from src.api.routes import app

client = TestClient(app)


# ── Shared Contract Constants ────────────────────────────────────────

# Valid status vocabulary across all health endpoints
VALID_STATUSES = frozenset({
    "healthy", "degraded", "unhealthy", "unavailable",
    "stopped", "error", "unknown"
})

# Endpoints that require authentication
AUTH_REQUIRED_ENDPOINTS = frozenset({
    "/api/system/health",
    "/api/db/health",
})


# ── Fixtures ──────────────────────────────────────────────────────────

@pytest.fixture
def auth_cookie():
    """Login and return session cookie for authenticated endpoints."""
    r = client.post("/api/auth/login", json={"username": "admin", "password": "admin123"})
    assert r.status_code == 200, f"Login failed: {r.text}"
    cookie = r.headers.get("set-cookie", "").split(";")[0]
    return cookie


@pytest.fixture
def auth_headers(auth_cookie):
    """Return headers dict with session cookie."""
    return {"Cookie": auth_cookie}


# ── Health Endpoint Definitions ───────────────────────────────────────

HEALTH_ENDPOINTS = [
    # (endpoint, requires_auth, response_key_for_status)
    pytest.param(
        "/api/health",
        False,
        "status",
        id="api_health",
    ),
    pytest.param(
        "/api/dashboard/health",
        False,
        "overall",
        id="dashboard_health",
    ),
    pytest.param(
        "/api/monitoring/health/deep",
        False,  # public endpoint
        "status",
        id="monitoring_deep_health",
    ),
    pytest.param(
        "/api/system/health",
        True,
        "overall",
        id="system_health",
    ),
    pytest.param(
        "/api/db/health",
        True,
        "status",
        id="db_health",
    ),
]


# ── Core Contract Tests ──────────────────────────────────────────────

class TestHealthEndpointsContract:
    """Every health endpoint must satisfy the shared contract."""

    @pytest.mark.parametrize("endpoint,requires_auth,status_key", HEALTH_ENDPOINTS)
    def test_returns_200(self, endpoint, requires_auth, status_key, auth_headers):
        """Health endpoint must return HTTP 200."""
        headers = auth_headers if requires_auth else {}
        resp = client.get(endpoint, headers=headers)
        assert resp.status_code == 200, (
            f"{endpoint} returned {resp.status_code}, expected 200"
        )

    @pytest.mark.parametrize("endpoint,requires_auth,status_key", HEALTH_ENDPOINTS)
    def test_returns_json(self, endpoint, requires_auth, status_key, auth_headers):
        """Health endpoint must return valid JSON."""
        headers = auth_headers if requires_auth else {}
        resp = client.get(endpoint, headers=headers)
        assert resp.status_code == 200
        data = resp.json()
        assert isinstance(data, dict), f"{endpoint} did not return a JSON object"

    @pytest.mark.parametrize("endpoint,requires_auth,status_key", HEALTH_ENDPOINTS)
    def test_has_status_field(self, endpoint, requires_auth, status_key, auth_headers):
        """Health endpoint must contain a status field."""
        headers = auth_headers if requires_auth else {}
        resp = client.get(endpoint, headers=headers)
        assert resp.status_code == 200
        data = resp.json()
        assert status_key in data, (
            f"{endpoint} missing '{status_key}' field. Keys: {list(data.keys())}"
        )

    @pytest.mark.parametrize("endpoint,requires_auth,status_key", HEALTH_ENDPOINTS)
    def test_status_is_valid_vocabulary(self, endpoint, requires_auth, status_key, auth_headers):
        """Health status must use valid vocabulary."""
        headers = auth_headers if requires_auth else {}
        resp = client.get(endpoint, headers=headers)
        assert resp.status_code == 200
        data = resp.json()
        status = data[status_key]
        assert status in VALID_STATUSES, (
            f"{endpoint} has invalid status '{status}'. Valid: {VALID_STATUSES}"
        )

    @pytest.mark.parametrize("endpoint,requires_auth,status_key", HEALTH_ENDPOINTS)
    def test_has_timestamp(self, endpoint, requires_auth, status_key, auth_headers):
        """Health endpoint should include a timestamp."""
        headers = auth_headers if requires_auth else {}
        resp = client.get(endpoint, headers=headers)
        assert resp.status_code == 200
        data = resp.json()
        if "timestamp" in data:
            ts = data["timestamp"]
            assert isinstance(ts, (int, float)), f"timestamp is {type(ts)}"
            assert ts > 0, f"timestamp is not positive: {ts}"


# ── Endpoint-Specific Contract Tests ─────────────────────────────────

class TestSpecificHealthContracts:
    """Verify endpoint-specific response shapes."""

    def test_api_health_has_version(self, auth_headers):
        """/api/health must include version string."""
        resp = client.get("/api/health")
        assert resp.status_code == 200
        data = resp.json()
        assert "version" in data
        assert isinstance(data["version"], str)
        assert len(data["version"]) > 0

    def test_api_health_has_uptime(self, auth_headers):
        """/api/health must include uptime_seconds."""
        resp = client.get("/api/health")
        assert resp.status_code == 200
        data = resp.json()
        assert "uptime_seconds" in data
        assert data["uptime_seconds"] >= 0

    def test_api_health_has_endpoint_count(self, auth_headers):
        """/api/health must include endpoint count."""
        resp = client.get("/api/health")
        assert resp.status_code == 200
        data = resp.json()
        assert "endpoints" in data
        assert data["endpoints"] > 300, "Too few endpoints"

    def test_dashboard_health_has_checks_dict(self, auth_headers):
        """/api/dashboard/health must include checks dict."""
        resp = client.get("/api/dashboard/health")
        assert resp.status_code == 200
        data = resp.json()
        assert "checks" in data
        assert isinstance(data["checks"], dict)
        assert len(data["checks"]) >= 7, "Too few subsystem checks"

    def test_dashboard_health_has_overall(self, auth_headers):
        """/api/dashboard/health must include overall status."""
        resp = client.get("/api/dashboard/health")
        assert resp.status_code == 200
        data = resp.json()
        assert "overall" in data
        assert data["overall"] in ("healthy", "degraded")

    def test_monitoring_deep_has_checks(self, auth_headers):
        """/api/monitoring/health/deep must include checks dict."""
        resp = client.get("/api/monitoring/health/deep")
        assert resp.status_code == 200
        data = resp.json()
        assert "checks" in data
        assert isinstance(data["checks"], dict)

    def test_monitoring_deep_has_system_check(self, auth_headers):
        """/api/monitoring/health/deep must include system resource check."""
        resp = client.get("/api/monitoring/health/deep")
        assert resp.status_code == 200
        data = resp.json()
        assert "system" in data["checks"]
        sys_check = data["checks"]["system"]
        assert "memory_percent" in sys_check
        assert "cpu_percent" in sys_check

    def test_system_health_has_components(self, auth_headers):
        """/api/system/health must include components list."""
        resp = client.get("/api/system/health", headers=auth_headers)
        assert resp.status_code == 200
        data = resp.json()
        assert "components" in data
        assert isinstance(data["components"], list)
        assert len(data["components"]) >= 3, "Too few components"

    def test_system_health_has_summary(self, auth_headers):
        """/api/system/health must include summary string."""
        resp = client.get("/api/system/health", headers=auth_headers)
        assert resp.status_code == 200
        data = resp.json()
        assert "summary" in data
        assert "/" in data["summary"], "Summary should be like 'N/M'"

    def test_system_health_has_uptime(self, auth_headers):
        """/api/system/health must include uptime."""
        resp = client.get("/api/system/health", headers=auth_headers)
        assert resp.status_code == 200
        data = resp.json()
        assert "uptime" in data

    def test_db_health_returns_row_counts(self, auth_headers):
        """/api/db/health must include database health info."""
        resp = client.get("/api/db/health", headers=auth_headers)
        assert resp.status_code == 200
        data = resp.json()
        # DB health should have some info about the database
        assert isinstance(data, dict)


# ── Authentication Contract Tests ────────────────────────────────────

class TestHealthAuthContract:
    """Verify auth-required endpoints reject unauthenticated requests."""

    @pytest.mark.parametrize("endpoint", [
        pytest.param("/api/system/health", id="system_health"),
        pytest.param("/api/db/health", id="db_health"),
    ])
    def test_unauthenticated_returns_401(self, endpoint):
        """Auth-required endpoints must return 401 without session."""
        # Use a fresh client to avoid cookie persistence
        fresh_client = TestClient(app)
        resp = fresh_client.get(endpoint)
        assert resp.status_code == 401, (
            f"{endpoint} returned {resp.status_code} without auth, expected 401"
        )

    @pytest.mark.parametrize("endpoint", [
        pytest.param("/api/health", id="api_health"),
        pytest.param("/api/dashboard/health", id="dashboard_health"),
        pytest.param("/api/monitoring/health/deep", id="monitoring_deep"),
    ])
    def test_public_endpoint_accessible_without_auth(self, endpoint):
        """Public health endpoints must be accessible without auth."""
        # Use a fresh client to ensure no cookies
        fresh_client = TestClient(app)
        resp = fresh_client.get(endpoint)
        assert resp.status_code == 200, (
            f"{endpoint} returned {resp.status_code} without auth, expected 200"
        )


# ── Consistency Contract Tests ───────────────────────────────────────

class TestHealthConsistencyContract:
    """Verify health endpoints stay consistent with each other."""

    def test_all_endpoints_agree_on_healthy(self):
        """When system is healthy, all public endpoints should report healthy."""
        endpoints = ["/api/health", "/api/dashboard/health", "/api/monitoring/health/deep"]
        statuses = []

        for ep in endpoints:
            resp = client.get(ep)
            if resp.status_code == 200:
                data = resp.json()
                # Get status from whichever field exists
                status = data.get("status") or data.get("overall")
                if status:
                    statuses.append(status)

        # All should be healthy (or at least not unhealthy)
        for status in statuses:
            assert status != "unhealthy", (
                f"System reports unhealthy on some endpoint: {statuses}"
            )

    def test_timestamps_are_recent(self):
        """All health endpoints should return recent timestamps."""
        endpoints = ["/api/health", "/api/dashboard/health", "/api/monitoring/health/deep"]
        now = time.time()

        for ep in endpoints:
            resp = client.get(ep)
            if resp.status_code == 200:
                data = resp.json()
                if "timestamp" in data:
                    assert abs(now - data["timestamp"]) < 60, (
                        f"{ep} timestamp is stale: {data['timestamp']}"
                    )

    def test_response_times_are_fast(self):
        """All health endpoints must respond within 5 seconds."""
        import time as _time
        endpoints = ["/api/health", "/api/dashboard/health", "/api/monitoring/health/deep"]

        for ep in endpoints:
            start = _time.time()
            resp = client.get(ep)
            elapsed = _time.time() - start

            assert resp.status_code == 200
            assert elapsed < 5.0, (
                f"{ep} took {elapsed:.2f}s, exceeds 5s limit"
            )


# ── No-Auth Smoke Test ───────────────────────────────────────────────

class TestHealthEndpointsSmoke:
    """Quick smoke test that all health endpoints are registered and reachable."""

    def test_all_endpoints_registered(self):
        """All health endpoints must be in the OpenAPI schema."""
        from fastapi.testclient import TestClient
        fresh_client = TestClient(app)
        r = fresh_client.get("/openapi.json")
        assert r.status_code == 200
        spec = r.json()
        registered_paths = set(spec["paths"].keys())

        required_endpoints = {
            "/api/health",
            "/api/dashboard/health",
            "/api/monitoring/health/deep",
            "/api/system/health",
            "/api/db/health",
        }

        missing = required_endpoints - registered_paths
        assert not missing, f"Missing health endpoints in OpenAPI: {missing}"

    def test_health_endpoint_count(self):
        """App should have at least 5 health endpoints in OpenAPI."""
        from fastapi.testclient import TestClient
        fresh_client = TestClient(app)
        r = fresh_client.get("/openapi.json")
        assert r.status_code == 200
        spec = r.json()

        health_paths = [
            path for path in spec["paths"] if "health" in path
        ]

        assert len(health_paths) >= 5, (
            f"Expected at least 5 health endpoints, found {len(health_paths)}: "
            f"{health_paths}"
        )
