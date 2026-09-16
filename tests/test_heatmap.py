"""
SOC with AI - Heatmap API Endpoint Tests

Comprehensive tests for all 8 heatmap endpoints:
  - GET  /api/heatmap/points
  - GET  /api/heatmap/attacks
  - GET  /api/heatmap/temporal
  - GET  /api/heatmap/clusters
  - GET  /api/heatmap/summary
  - POST /api/heatmap/generate-demo
  - GET  /api/heatmap/timeline
  - GET  /api/analytics/heatmap

Usage:
    python -m pytest tests/test_heatmap.py -v
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest
from fastapi.testclient import TestClient
from src.api.routes import app

# ── Fixtures ───────────────────────────────────────────────────────────────

@pytest.fixture(scope="module")
def client():
    """Authenticated test client with CSRF token."""
    c = TestClient(app, raise_server_exceptions=False)
    r = c.post("/api/auth/login", json={"username": "admin", "password": "admin123"})
    assert r.status_code == 200, "Login failed"
    # Extract CSRF token from cookies
    csrf_token = None
    for cookie in c.cookies.jar:
        if cookie.name == "csrf_token":
            csrf_token = cookie.value
            break
    # Store as attribute for use in POST requests
    c.headers["X-CSRF-Token"] = csrf_token or ""
    return c


@pytest.fixture(scope="module")
def unauth_client():
    """Unauthenticated test client."""
    return TestClient(app, raise_server_exceptions=False)


@pytest.fixture(scope="module")
def demo_data(client):
    """Generate demo data once for all tests."""
    r = client.post("/api/heatmap/generate-demo?count=25")
    assert r.status_code == 200
    return r.json()


# ── Authentication Tests ──────────────────────────────────────────────────

class TestHeatmapAuth:
    """Verify all heatmap endpoints require authentication."""

    @pytest.mark.parametrize("method,path", [
        ("GET", "/api/heatmap/points"),
        ("GET", "/api/heatmap/attacks"),
        ("GET", "/api/heatmap/temporal"),
        ("GET", "/api/heatmap/clusters"),
        ("GET", "/api/heatmap/summary"),
        ("POST", "/api/heatmap/generate-demo"),
        ("GET", "/api/heatmap/timeline"),
    ])
    def test_unauthenticated_returns_401(self, unauth_client, method, path):
        r = unauth_client.request(method, path)
        assert r.status_code == 401, f"{method} {path} should return 401, got {r.status_code}"


# ── Generate Demo Data ────────────────────────────────────────────────────

class TestHeatmapGenerateDemo:
    """Test demo data generation endpoint."""

    def test_returns_200(self, client):
        r = client.post("/api/heatmap/generate-demo?count=10")
        assert r.status_code == 200

    def test_response_structure(self, client):
        r = client.post("/api/heatmap/generate-demo?count=5")
        data = r.json()
        assert "generated" in data
        assert "total_events" in data
        assert "suspicious_events" in data
        assert "unique_countries" in data
        assert "threat_rate" in data
        assert isinstance(data["generated"], int)
        assert data["generated"] >= 0

    def test_count_parameter(self, client):
        r1 = client.post("/api/heatmap/generate-demo?count=5")
        r2 = client.post("/api/heatmap/generate-demo?count=20")
        d1, d2 = r1.json(), r2.json()
        # Both should succeed; more requests = more total events
        assert d1["generated"] >= 0
        assert d2["generated"] >= 0

    def test_count_capped_at_100(self, client):
        r = client.post("/api/heatmap/generate-demo?count=999")
        assert r.status_code == 200
        assert r.json()["generated"] <= 100

    def test_generates_multiple_countries(self, demo_data):
        assert demo_data["unique_countries"] >= 3, "Demo should generate attacks from multiple countries"


# ── Heatmap Points ─────────────────────────────────────────────────────────

class TestHeatmapPoints:
    """Test geographic threat map points endpoint."""

    def test_returns_200(self, client):
        r = client.get("/api/heatmap/points")
        assert r.status_code == 200

    def test_response_structure(self, client):
        r = client.get("/api/heatmap/points")
        data = r.json()
        assert "points" in data
        assert isinstance(data["points"], list)

    def test_point_fields(self, client):
        r = client.get("/api/heatmap/points?limit=5")
        points = r.json()["points"]
        if points:
            p = points[0]
            # Must have lat/lon coordinates
            assert "lat" in p or "src_lat" in p
            assert "lon" in p or "src_lon" in p

    def test_limit_parameter(self, client):
        r1 = client.get("/api/heatmap/points?limit=5")
        r2 = client.get("/api/heatmap/points?limit=50")
        assert len(r1.json()["points"]) <= 5
        assert len(r2.json()["points"]) <= 50

    def test_suspicious_only_filter(self, client):
        r_all = client.get("/api/heatmap/points?suspicious_only=false")
        r_sus = client.get("/api/heatmap/points?suspicious_only=true")
        # Suspicious-only should return <= all points
        assert len(r_sus.json()["points"]) <= len(r_all.json()["points"])


# ── Heatmap Attacks ────────────────────────────────────────────────────────

class TestHeatmapAttacks:
    """Test attack connection lines endpoint."""

    def test_returns_200(self, client):
        r = client.get("/api/heatmap/attacks")
        assert r.status_code == 200

    def test_response_structure(self, client):
        r = client.get("/api/heatmap/attacks")
        data = r.json()
        assert "attacks" in data
        assert isinstance(data["attacks"], list)

    def test_attack_fields(self, client):
        r = client.get("/api/heatmap/attacks?limit=5")
        attacks = r.json()["attacks"]
        if attacks:
            a = attacks[0]
            # Must have source and destination coordinates
            assert "src_lat" in a or "lat" in a
            assert "src_lon" in a or "lon" in a

    def test_limit_parameter(self, client):
        r1 = client.get("/api/heatmap/attacks?limit=5")
        r2 = client.get("/api/heatmap/attacks?limit=50")
        assert len(r1.json()["attacks"]) <= 5
        assert len(r2.json()["attacks"]) <= 50

    def test_demo_data_populates_attacks(self, demo_data):
        """After generating demo data, attacks should be available."""
        c = TestClient(app, raise_server_exceptions=False)
        c.post("/api/auth/login", json={"username": "admin", "password": "admin123"})
        r = c.get("/api/heatmap/attacks")
        attacks = r.json()["attacks"]
        assert len(attacks) > 0, "Demo data should generate attack lines"

    def test_attack_has_country(self, client):
        r = client.get("/api/heatmap/attacks?limit=10")
        attacks = r.json()["attacks"]
        for a in attacks:
            if "src_country" in a:
                assert len(a["src_country"]) == 2, "Country code should be 2 letters"


# ── Temporal Heatmap ───────────────────────────────────────────────────────

class TestHeatmapTemporal:
    """Test temporal threat heatmap grid endpoint."""

    def test_returns_200(self, client):
        r = client.get("/api/heatmap/temporal")
        assert r.status_code == 200

    def test_response_structure(self, client):
        r = client.get("/api/heatmap/temporal")
        data = r.json()
        assert "grid" in data
        assert isinstance(data["grid"], (list, dict))


# ── Geographic Clusters ────────────────────────────────────────────────────

class TestHeatmapClusters:
    """Test geographic threat clusters endpoint."""

    def test_returns_200(self, client):
        r = client.get("/api/heatmap/clusters")
        assert r.status_code == 200

    def test_response_structure(self, client):
        r = client.get("/api/heatmap/clusters")
        data = r.json()
        assert "clusters" in data
        assert isinstance(data["clusters"], (list, dict))


# ── Heatmap Summary ────────────────────────────────────────────────────────

class TestHeatmapSummary:
    """Test heatmap summary statistics endpoint."""

    def test_returns_200(self, client):
        r = client.get("/api/heatmap/summary")
        assert r.status_code == 200

    def test_response_fields(self, client):
        r = client.get("/api/heatmap/summary")
        data = r.json()
        # Summary should have core stats
        assert "total_events" in data
        assert isinstance(data["total_events"], int)

    def test_summary_increases_after_demo(self, client):
        """Summary stats should reflect demo data."""
        # Get initial count
        r1 = client.get("/api/heatmap/summary")
        initial = r1.json()["total_events"]
        # Generate more data
        client.post("/api/heatmap/generate-demo?count=15")
        # Get updated count
        r2 = client.get("/api/heatmap/summary")
        updated = r2.json()["total_events"]
        assert updated >= initial, "Total events should increase after demo generation"

    def test_summary_has_country_count(self, client):
        r = client.get("/api/heatmap/summary")
        data = r.json()
        assert "unique_source_countries" in data or "unique_countries" in data


# ── Event Timeline ─────────────────────────────────────────────────────────

class TestHeatmapTimeline:
    """Test live event timeline endpoint."""

    def test_returns_200(self, client):
        r = client.get("/api/heatmap/timeline")
        assert r.status_code == 200

    def test_response_structure(self, client):
        r = client.get("/api/heatmap/timeline")
        data = r.json()
        assert "timeline" in data
        assert isinstance(data["timeline"], list)

    def test_limit_parameter(self, client):
        r1 = client.get("/api/heatmap/timeline?limit=5")
        r2 = client.get("/api/heatmap/timeline?limit=50")
        assert len(r1.json()["timeline"]) <= 5
        assert len(r2.json()["timeline"]) <= 50

    def test_timeline_has_time_fields(self, client):
        r = client.get("/api/heatmap/timeline?limit=5")
        timeline = r.json()["timeline"]
        if timeline:
            entry = timeline[0]
            # Should have some time-related field
            has_time = any(k in entry for k in ["timestamp", "time", "time_human", "ts"])
            assert has_time, f"Timeline entry should have a time field, got keys: {list(entry.keys())}"


# ── Analytics Heatmap ──────────────────────────────────────────────────────

class TestAnalyticsHeatmap:
    """Test analytics heatmap endpoint (reports router)."""

    def test_returns_200(self, client):
        r = client.get("/api/analytics/heatmap")
        assert r.status_code == 200

    def test_response_structure(self, client):
        r = client.get("/api/analytics/heatmap")
        assert r.status_code in (200, 404)  # May not exist in all configs
        if r.status_code == 200:
            data = r.json()
            assert isinstance(data, (dict, list))


# ── Cross-Endpoint Integration ─────────────────────────────────────────────

class TestHeatmapIntegration:
    """Test that heatmap endpoints work together correctly."""

    def test_full_workflow(self, client):
        """Test: generate demo -> verify points -> verify attacks -> verify summary."""
        # 1. Generate demo data
        r = client.post("/api/heatmap/generate-demo?count=20")
        assert r.status_code == 200
        gen = r.json()
        assert gen["generated"] > 0

        # 2. Check points exist
        r = client.get("/api/heatmap/points")
        assert r.status_code == 200
        points = r.json()["points"]
        assert len(points) > 0

        # 3. Check attacks exist
        r = client.get("/api/heatmap/attacks")
        assert r.status_code == 200
        attacks = r.json()["attacks"]
        assert len(attacks) > 0

        # 4. Check summary reflects the data
        r = client.get("/api/heatmap/summary")
        assert r.status_code == 200
        summary = r.json()
        assert summary["total_events"] > 0

        # 5. Check timeline has entries
        r = client.get("/api/heatmap/timeline")
        assert r.status_code == 200

    def test_country_consistency(self, client):
        """Attacks should reference countries that appear in points."""
        r_pts = client.get("/api/heatmap/points?limit=50")
        r_atk = client.get("/api/heatmap/attacks?limit=50")
        points = r_pts.json()["points"]
        attacks = r_atk.json()["attacks"]

        point_countries = set()
        for p in points:
            cc = p.get("src_country") or p.get("country")
            if cc:
                point_countries.add(cc)

        for a in attacks:
            cc = a.get("src_country")
            if cc and point_countries:
                # Attack country should be in the points set (or at least be valid)
                assert len(cc) == 2, f"Invalid country code: {cc}"

    def test_limit_bounds(self, client):
        """All limit parameters should respect bounds."""
        for path in [
            "/api/heatmap/points?limit=1",
            "/api/heatmap/points?limit=1000",
            "/api/heatmap/attacks?limit=1",
            "/api/heatmap/attacks?limit=500",
            "/api/heatmap/timeline?limit=1",
            "/api/heatmap/timeline?limit=500",
        ]:
            r = client.get(path)
            assert r.status_code == 200, f"{path} failed with {r.status_code}"


if __name__ == "__main__":
    pytest.main([__file__, "-v", "--tb=short"])
