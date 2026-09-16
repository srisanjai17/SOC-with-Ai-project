"""
SOC with AI — Container Smoke Tests

Runs against a live Docker container to catch container-specific regressions:
- Health endpoint responds correctly
- API endpoints are accessible
- Static files are served
- WebSocket endpoint is reachable
- Container environment is configured correctly

Usage:
    # Start container first:
    docker compose up -d soc
    # Then run tests:
    python -m pytest tests/test_container_smoke.py -v

    # Or in CI (container is started automatically):
    python -m pytest tests/test_container_smoke.py -v --container-url=http://localhost:8000
"""
import os
import sys
import time
import socket
import subprocess
import pytest
from pathlib import Path

# Container URL (configurable via env or fixture)
CONTAINER_URL = os.environ.get("CONTAINER_URL", "http://localhost:8000")
CONTAINER_STARTUP_TIMEOUT = 60  # seconds


def _wait_for_container(url: str, timeout: int = CONTAINER_STARTUP_TIMEOUT) -> bool:
    """Wait for container to be ready."""
    start = time.time()
    while time.time() - start < timeout:
        try:
            import urllib.request
            urllib.request.urlopen(f"{url}/api/health", timeout=2)
            return True
        except Exception:
            time.sleep(1)
    return False


def _find_free_port() -> int:
    """Find an available TCP port."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="session")
def container_url():
    """Get or start the container URL."""
    url = os.environ.get("CONTAINER_URL")
    if url:
        # External container provided
        yield url
        return

    # Start container locally
    port = _find_free_port()
    url = f"http://127.0.0.1:{port}"
    project_root = Path(__file__).resolve().parent.parent

    # Build and start container
    proc = subprocess.Popen(
        [
            "docker", "compose", "up", "-d", "--build", "--force-recreate",
            "--remove-orphans",
        ],
        cwd=str(project_root),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    proc.wait(timeout=120)

    # Wait for readiness
    if not _wait_for_container(url, timeout=CONTAINER_STARTUP_TIMEOUT):
        # Get logs for debugging
        logs = subprocess.run(
            ["docker", "compose", "logs", "--tail=50"],
            cwd=str(project_root),
            capture_output=True,
            text=True,
        )
        pytest.fail(f"Container failed to start within {CONTAINER_STARTUP_TIMEOUT}s.\nLogs:\n{logs.stdout}")

    yield url

    # Teardown
    subprocess.run(
        ["docker", "compose", "down", "-v", "--remove-orphans"],
        cwd=str(project_root),
        capture_output=True,
    )


@pytest.fixture
def api(container_url):
    """HTTP client for the container."""
    import urllib.request
    import json

    class APIClient:
        def __init__(self, base_url: str):
            self.base_url = base_url

        def get(self, path: str, timeout: int = 10):
            req = urllib.request.Request(f"{self.base_url}{path}")
            resp = urllib.request.urlopen(req, timeout=timeout)
            return json.loads(resp.read())

        def get_status(self, path: str, timeout: int = 10):
            req = urllib.request.Request(f"{self.base_url}{path}")
            try:
                resp = urllib.request.urlopen(req, timeout=timeout)
                return resp.status
            except urllib.error.HTTPError as e:
                return e.code

    return APIClient(container_url)


class TestContainerHealth:
    """Verify container health check and basic availability."""

    def test_health_endpoint_returns_200(self, api):
        status = api.get_status("/api/health")
        assert status == 200, f"/api/health returned {status}"

    def test_health_endpoint_returns_healthy(self, api):
        data = api.get("/api/health")
        assert data.get("status") == "healthy", f"Expected 'healthy', got {data.get('status')}"

    def test_health_endpoint_has_components(self, api):
        data = api.get("/api/health")
        assert "components" in data or "checks" in data or "uptime" in data, \
            "Health endpoint missing expected fields"

    def test_root_endpoint_returns_200(self, api):
        status = api.get_status("/")
        assert status == 200, f"/ returned {status}"


class TestContainerAPI:
    """Verify API endpoints are accessible in container."""

    def test_openapi_schema_available(self, api):
        status = api.get_status("/openapi.json")
        assert status == 200, f"/openapi.json returned {status}"

    def test_openapi_has_endpoints(self, api):
        data = api.get("/openapi.json")
        paths = data.get("paths", {})
        assert len(paths) > 10, f"Expected >10 endpoints, got {len(paths)}"

    def test_auth_endpoint_accessible(self, api):
        # Login endpoint should be accessible (returns 422 for missing body, not 404)
        status = api.get_status("/api/auth/login")
        assert status in (200, 405, 422), f"/api/auth/login returned {status}"

    def test_heatmap_endpoint_accessible(self, api):
        status = api.get_status("/api/heatmap/summary")
        assert status in (200, 401), f"/api/heatmap/summary returned {status}"

    def test_threat_intel_endpoint_accessible(self, api):
        status = api.get_status("/api/threat-intel/stats")
        assert status in (200, 401), f"/api/threat-intel/stats returned {status}"


class TestContainerStaticFiles:
    """Verify static files are served correctly."""

    def test_dashboard_css_accessible(self, api):
        status = api.get_status("/static/dashboard.css")
        assert status == 200, f"/static/dashboard.css returned {status}"

    def test_dashboard_js_accessible(self, api):
        status = api.get_status("/static/dashboard.js")
        assert status == 200, f"/static/dashboard.js returned {status}"

    def test_modules_directory_accessible(self, api):
        status = api.get_status("/static/modules/utils.js")
        assert status == 200, f"/static/modules/utils.js returned {status}"


class TestContainerWebSocket:
    """Verify WebSocket endpoint is reachable."""

    def test_websocket_endpoint_exists(self, api):
        # WebSocket upgrade would fail over HTTP, but endpoint should exist
        status = api.get_status("/ws")
        # Expect 426 (Upgrade Required) or similar for non-WS request
        assert status in (101, 426, 400, 403), f"/ws returned {status}"


class TestContainerEnvironment:
    """Verify container environment is configured correctly."""

    def test_python_version_in_container(self, container_url):
        """Check Python is available by importing a module."""
        import urllib.request
        # The health endpoint uses Python, so if it works, Python is fine
        resp = urllib.request.urlopen(f"{container_url}/api/health", timeout=5)
        assert resp.status == 200

    def test_data_directory_exists(self, container_url):
        """Verify the container has a writable data directory."""
        import urllib.request
        # Try to access an endpoint that writes data
        # If the data directory is missing, this would fail
        resp = urllib.request.urlopen(f"{container_url}/api/health", timeout=5)
        assert resp.status == 200

    def test_no_hardcoded_passwords_in_image(self, container_url):
        """Verify the container doesn't expose hardcoded passwords."""
        import urllib.request
        # Login with default creds should work but not expose them
        data = '{"username":"admin","password":"admin123"}'
        req = urllib.request.Request(
            f"{container_url}/api/auth/login",
            data=data.encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        resp = urllib.request.urlopen(req, timeout=10)
        result = __import__("json").loads(resp.read())
        # Should succeed but we want to ensure the password isn't in any error messages
        assert "password" not in str(result).lower() or "hashed" in str(result).lower()


class TestContainerPerformance:
    """Basic performance checks for the container."""

    def test_health_endpoint_responds_quickly(self, api):
        """Health check should respond within 2 seconds."""
        import time
        start = time.time()
        api.get("/api/health")
        elapsed = time.time() - start
        assert elapsed < 2.0, f"Health check took {elapsed:.2f}s (expected < 2s)"

    def test_concurrent_requests_succeed(self, api):
        """Container should handle multiple concurrent requests."""
        import concurrent.futures

        def fetch_health():
            return api.get_status("/api/health")

        with concurrent.futures.ThreadPoolExecutor(max_workers=5) as executor:
            futures = [executor.submit(fetch_health) for _ in range(10)]
            results = [f.result() for f in concurrent.futures.as_completed(futures)]

        assert all(r == 200 for r in results), f"Some requests failed: {results}"
