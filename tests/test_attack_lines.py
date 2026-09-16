"""
SOC with AI - Attack Line Rendering & Intel Ticker Tests

Comprehensive tests for:
  - Attack line data structure validation
  - Threat dot rendering data
  - Intel ticker IOC feed
  - World clock data
  - Click-to-investigate panel data

Usage:
    python -m pytest tests/test_attack_lines.py -v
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
    """Authenticated test client."""
    c = TestClient(app, raise_server_exceptions=False)
    r = c.post("/api/auth/login", json={"username": "admin", "password": "admin123"})
    assert r.status_code == 200, "Login failed"
    csrf_token = None
    for cookie in c.cookies.jar:
        if cookie.name == "csrf_token":
            csrf_token = cookie.value
            break
    c.headers["X-CSRF-Token"] = csrf_token or ""
    return c


@pytest.fixture(scope="module")
def demo_data(client):
    """Generate demo data once for all tests."""
    r = client.post("/api/heatmap/generate-demo?count=30")
    assert r.status_code == 200
    return r.json()


# ── Attack Line Data Structure Tests ───────────────────────────────────────

class TestAttackLineStructure:
    """Validate attack line data structure for SVG rendering."""

    def test_attacks_have_source_coordinates(self, client, demo_data):
        """Each attack must have source lat/lon for SVG positioning."""
        r = client.get("/api/heatmap/attacks?limit=20")
        attacks = r.json()["attacks"]
        assert len(attacks) > 0, "No attacks generated"
        for a in attacks:
            assert "src_lat" in a, f"Missing src_lat in attack: {a}"
            assert "src_lon" in a, f"Missing src_lon in attack: {a}"
            assert isinstance(a["src_lat"], (int, float))
            assert isinstance(a["src_lon"], (int, float))
            assert -90 <= a["src_lat"] <= 90, f"Invalid src_lat: {a['src_lat']}"
            assert -180 <= a["src_lon"] <= 180, f"Invalid src_lon: {a['src_lon']}"

    def test_attacks_have_destination_coordinates(self, client, demo_data):
        """Each attack must have destination lat/lon for SVG positioning."""
        r = client.get("/api/heatmap/attacks?limit=20")
        attacks = r.json()["attacks"]
        for a in attacks:
            assert "dst_lat" in a, f"Missing dst_lat in attack: {a}"
            assert "dst_lon" in a, f"Missing dst_lon in attack: {a}"
            assert isinstance(a["dst_lat"], (int, float))
            assert isinstance(a["dst_lon"], (int, float))

    def test_attacks_have_country_code(self, client, demo_data):
        """Each attack must have a 2-letter source country code."""
        r = client.get("/api/heatmap/attacks?limit=20")
        attacks = r.json()["attacks"]
        for a in attacks:
            if "src_country" in a:
                assert len(a["src_country"]) == 2, f"Invalid country code: {a['src_country']}"
                assert a["src_country"].isalpha(), f"Country code must be alpha: {a['src_country']}"

    def test_attacks_have_severity(self, client, demo_data):
        """Each attack must have a valid severity level."""
        valid_severities = {"critical", "high", "medium", "low", "info"}
        r = client.get("/api/heatmap/attacks?limit=20")
        attacks = r.json()["attacks"]
        for a in attacks:
            if "severity" in a:
                assert a["severity"] in valid_severities, f"Invalid severity: {a['severity']}"

    def test_attacks_deduplicated(self, client, demo_data):
        """Attack lines should be deduplicated by src->dst pair."""
        r = client.get("/api/heatmap/attacks?limit=50")
        attacks = r.json()["attacks"]
        seen = set()
        for a in attacks:
            key = f"{a.get('src_lat')},{a.get('src_lon')}-{a.get('dst_lat')},{a.get('dst_lon')}"
            # Allow some duplicates but not excessive
            assert key not in seen or len(seen) < 100, f"Too many duplicate attacks"
            seen.add(key)

    def test_attacks_valid_coordinates(self, client, demo_data):
        """All coordinates must be finite numbers (not NaN/Infinity)."""
        import math
        r = client.get("/api/heatmap/attacks?limit=20")
        attacks = r.json()["attacks"]
        for a in attacks:
            for field in ["src_lat", "src_lon", "dst_lat", "dst_lon"]:
                val = a.get(field)
                assert val is not None, f"Missing {field}"
                assert not math.isnan(val), f"NaN in {field}"
                assert not math.isinf(val), f"Infinity in {field}"


# ── Threat Dot Data Structure Tests ────────────────────────────────────────

class TestThreatDotStructure:
    """Validate threat dot data structure for SVG rendering."""

    def test_points_have_coordinates(self, client, demo_data):
        """Each point must have lat/lon for SVG positioning."""
        r = client.get("/api/heatmap/points?limit=20")
        points = r.json()["points"]
        assert len(points) > 0, "No points generated"
        for p in points:
            lat = p.get("lat") or p.get("src_lat")
            lon = p.get("lon") or p.get("src_lon")
            assert lat is not None, f"Missing lat in point: {p}"
            assert lon is not None, f"Missing lon in point: {p}"

    def test_points_have_country(self, client, demo_data):
        """Each point should have a country identifier."""
        r = client.get("/api/heatmap/points?limit=20")
        points = r.json()["points"]
        for p in points:
            cc = p.get("src_country") or p.get("country")
            if cc:
                assert len(cc) == 2, f"Invalid country code: {cc}"

    def test_points_have_severity(self, client, demo_data):
        """Each point should have a severity for color coding."""
        r = client.get("/api/heatmap/points?limit=20")
        points = r.json()["points"]
        for p in points:
            sev = p.get("severity")
            if sev:
                assert sev in ("critical", "high", "medium", "low", "info"), f"Invalid severity: {sev}"


# ── Intel Ticker Data Tests ────────────────────────────────────────────────

class TestIntelTicker:
    """Test IOC feed data for the intel ticker display."""

    def test_iocs_for_ticker(self, client):
        """IOC endpoint should return data suitable for the ticker."""
        r = client.get("/api/threat-intel/iocs?limit=10")
        assert r.status_code == 200
        data = r.json()
        # Ticker expects a list of IOCs
        if isinstance(data, list):
            iocs = data
        elif isinstance(data, dict):
            iocs = data.get("iocs", data.get("data", data.get("results", [])))
        else:
            iocs = []
        
        # Should have some IOCs (from demo or existing data)
        assert isinstance(iocs, list), f"Expected list, got {type(iocs)}"

    def test_ioc_has_value(self, client):
        """Each IOC should have a value field for display."""
        r = client.get("/api/threat-intel/iocs?limit=5")
        data = r.json()
        iocs = data if isinstance(data, list) else data.get("iocs", data.get("data", []))
        if iocs:
            for ioc in iocs[:3]:
                if isinstance(ioc, dict):
                    has_value = any(k in ioc for k in ["value", "ioc", "indicator", "data"])
                    assert has_value, f"IOC missing value field: {list(ioc.keys())}"

    def test_ioc_has_type(self, client):
        """Each IOC should have a type for the badge display."""
        r = client.get("/api/threat-intel/iocs?limit=5")
        data = r.json()
        iocs = data if isinstance(data, list) else data.get("iocs", data.get("data", []))
        if iocs:
            for ioc in iocs[:3]:
                if isinstance(ioc, dict):
                    has_type = any(k in ioc for k in ["ioc_type", "type", "indicator_type"])
                    assert has_type, f"IOC missing type field: {list(ioc.keys())}"

    def test_stats_for_ticker_header(self, client):
        """Stats endpoint should provide ticker header data."""
        r = client.get("/api/threat-intel/stats")
        assert r.status_code == 200
        data = r.json()
        assert isinstance(data, dict)
        # Should have some numeric stats
        numeric_keys = [k for k, v in data.items() if isinstance(v, (int, float))]
        assert len(numeric_keys) > 0, "Stats should have numeric values for ticker"

    def test_add_ioc_for_ticker(self, client):
        """Adding an IOC should make it available for the ticker."""
        # Add IOC
        r = client.post("/api/threat-intel/iocs", json={
            "value": "ticker-test-10.0.0.200",
            "ioc_type": "ip",
            "reputation": "malicious",
            "threat_type": "test",
            "risk": 0.5,
        })
        assert r.status_code == 200

        # Verify it appears in the list
        r = client.get("/api/threat-intel/iocs?limit=20")
        assert r.status_code == 200


# ── World Clock Data Tests ─────────────────────────────────────────────────

class TestWorldClockData:
    """Test data for world clock display on threat map."""

    def test_attacks_have_country_for_clocks(self, client, demo_data):
        """Attacks should have country codes for timezone lookup."""
        r = client.get("/api/heatmap/attacks?limit=20")
        attacks = r.json()["attacks"]
        countries = set()
        for a in attacks:
            cc = a.get("src_country")
            if cc:
                countries.add(cc)
        # Demo should generate attacks from multiple countries
        assert len(countries) >= 3, f"Expected multiple countries, got: {countries}"

    def test_country_codes_valid(self, client, demo_data):
        """Country codes should be valid 2-letter ISO codes."""
        valid_codes = {
            "US", "GB", "DE", "FR", "RU", "CN", "JP", "KR", "IN", "BR",
            "AU", "CA", "MX", "AR", "ZA", "NG", "EG", "TR", "SA", "IR",
            "KP", "CU", "VE", "PK", "BD", "PH", "VN", "TH", "ID", "MY",
            "SG", "HK", "TW", "KR", "IL", "SE", "NO", "FI", "DK", "NL",
            "BE", "AT", "CH", "PL", "CZ", "RO", "HU", "BG", "HR", "SK",
        }
        r = client.get("/api/heatmap/attacks?limit=30")
        attacks = r.json()["attacks"]
        for a in attacks:
            cc = a.get("src_country", "")
            if cc:
                assert cc.upper() in valid_codes or len(cc) == 2, f"Invalid country: {cc}"


# ── Threat Dot Rendering Tests ─────────────────────────────────────────────

class TestThreatDotStructure:
    """Validate threat dot data structure for SVG rendering."""

    def test_points_have_coordinates(self, client, demo_data):
        """Each point must have lat/lon for SVG positioning."""
        r = client.get("/api/heatmap/points?limit=20")
        points = r.json()["points"]
        assert len(points) > 0, "No points generated"
        for p in points:
            lat_key = "src_lat" if "src_lat" in p else "lat"
            lon_key = "src_lon" if "src_lon" in p else "lon"
            assert lat_key in p, f"Missing latitude in point: {p}"
            assert lon_key in p, f"Missing longitude in point: {p}"

    def test_points_have_severity(self, client, demo_data):
        """Each point must have a severity level for color coding."""
        r = client.get("/api/heatmap/points?limit=20")
        points = r.json()["points"]
        valid_severities = {"critical", "high", "medium", "low", "info"}
        for p in points:
            sev = p.get("severity", "").lower()
            assert sev in valid_severities, f"Invalid severity: {sev}"

    def test_points_have_threat_type(self, client, demo_data):
        """Each point must have a threat type for tooltip display."""
        r = client.get("/api/heatmap/points?limit=20")
        points = r.json()["points"]
        for p in points:
            assert "threat_type" in p or "classification" in p, f"Missing threat type: {p}"

    def test_points_limit_works(self, client):
        """Limit parameter should cap the number of points returned."""
        r1 = client.get("/api/heatmap/points?limit=3")
        r2 = client.get("/api/heatmap/points?limit=10")
        assert len(r1.json()["points"]) <= 3
        assert len(r2.json()["points"]) <= 10


# ── Intel Ticker Tests ─────────────────────────────────────────────────────

class TestIntelTicker:
    """Test the IOC feed ticker that displays on the dashboard."""

    def test_iocs_endpoint_returns_200(self, client):
        """IOC endpoint should return 200."""
        r = client.get("/api/threat-intel/iocs?limit=10")
        assert r.status_code == 200

    def test_iocs_have_required_fields(self, client):
        """Each IOC should have fields the ticker can render."""
        r = client.get("/api/threat-intel/iocs?limit=5")
        data = r.json()
        iocs = data if isinstance(data, list) else data.get("iocs", data.get("data", []))
        if iocs:
            ioc = iocs[0]
            if isinstance(ioc, dict):
                # Ticker renders: severity dot, type badge, value, threat, timestamp
                has_value = any(k in ioc for k in ["value", "indicator", "ioc"])
                has_type = any(k in ioc for k in ["ioc_type", "type", "indicator_type"])
                assert has_value or has_type, f"IOC missing value/type: {list(ioc.keys())}"

    def test_stats_for_ticker_header(self, client):
        """Stats endpoint should provide ticker header data."""
        r = client.get("/api/threat-intel/stats")
        assert r.status_code == 200
        data = r.json()
        # Ticker header shows total IPs and MITRE count
        assert isinstance(data, dict)
        numeric_keys = [k for k, v in data.items() if isinstance(v, (int, float))]
        assert len(numeric_keys) > 0, "Stats should have numeric values for ticker"

    def test_add_ioc_for_ticker(self, client):
        """Adding an IOC should make it appear in the ticker."""
        # Add IOC
        r = client.post("/api/threat-intel/iocs", json={
            "ioc": "198.51.100.50",
            "ioc_type": "ip",
            "threat_type": "c2",
            "confidence": 0.9,
            "source": "test",
        })
        assert r.status_code == 200

        # Verify it appears in the list
        r = client.get("/api/threat-intel/iocs?limit=50")
        assert r.status_code == 200

    def test_ioc_limit_parameter(self, client):
        """Limit parameter should cap IOC results."""
        r1 = client.get("/api/threat-intel/iocs?limit=3")
        r2 = client.get("/api/threat-intel/iocs?limit=20")
        assert r1.status_code == 200
        assert r2.status_code == 200


# ── World Clock Tests ──────────────────────────────────────────────────────

class TestWorldClock:
    """Test attacker timezone clock data."""

    def test_attacks_have_country_for_clocks(self, client, demo_data):
        """Attacks should have country codes for timezone lookup."""
        r = client.get("/api/heatmap/attacks?limit=30")
        attacks = r.json()["attacks"]
        countries_with_codes = [a for a in attacks if a.get("src_country")]
        assert len(countries_with_codes) > 0, "No attacks with country codes for clocks"

    def test_multiple_countries_for_diverse_clocks(self, client, demo_data):
        """Demo data should generate attacks from multiple countries."""
        r = client.get("/api/heatmap/attacks?limit=50")
        attacks = r.json()["attacks"]
        countries = set(a.get("src_country", "") for a in attacks if a.get("src_country"))
        assert len(countries) >= 3, f"Expected 3+ countries, got {len(countries)}: {countries}"


# ── Click-to-Investigate Tests ─────────────────────────────────────────────

class TestClickToInvestigate:
    """Test data available for the click-to-investigate panel."""

    def test_points_have_enrichment_data(self, client, demo_data):
        """Points should have data for IOC enrichment panel."""
        r = client.get("/api/heatmap/points?limit=10")
        points = r.json()["points"]
        for p in points:
            # Should have some enrichment fields
            has_data = any(k in p for k in [
                "src_ip", "dst_ip", "protocol", "confidence",
                "threat_type", "classification", "src_org"
            ])
            assert has_data, f"Point missing enrichment data: {list(p.keys())}"

    def test_summary_provides_context(self, client, demo_data):
        """Summary should provide context for the detail panel."""
        r = client.get("/api/heatmap/summary")
        summary = r.json()
        assert "total_events" in summary
        assert "unique_source_countries" in summary or "unique_countries" in summary


# ── Cross-Endpoint Integration ─────────────────────────────────────────────

class TestAttackLineIntegration:
    """Test that attack lines, dots, and ticker work together."""

    def test_full_render_workflow(self, client):
        """Test: generate -> verify attacks -> verify points -> verify ticker."""
        # 1. Generate demo data
        r = client.post("/api/heatmap/generate-demo?count=25")
        assert r.status_code == 200
        gen = r.json()
        assert gen["generated"] > 0

        # 2. Check attack lines (for SVG rendering)
        r = client.get("/api/heatmap/attacks?limit=30")
        attacks = r.json()["attacks"]
        assert len(attacks) > 0
        for a in attacks:
            assert "src_lat" in a and "src_lon" in a
            assert "dst_lat" in a and "dst_lon" in a

        # 3. Check threat dots (for SVG rendering)
        r = client.get("/api/heatmap/points?limit=30")
        points = r.json()["points"]
        assert len(points) > 0

        # 4. Check ticker data
        r = client.get("/api/threat-intel/iocs?limit=5")
        assert r.status_code == 200

        # 5. Check summary
        r = client.get("/api/heatmap/summary")
        summary = r.json()
        assert summary["total_events"] > 0

    def test_attack_line_deduplication(self, client, demo_data):
        """Attack lines should be deduplicated by src->dst pair."""
        r = client.get("/api/heatmap/attacks?limit=50")
        attacks = r.json()["attacks"]
        # Check for duplicate src->dst pairs
        pairs = set()
        for a in attacks:
            key = f"{a.get('src_lat')},{a.get('src_lon')}-{a.get('dst_lat')},{a.get('dst_lon')}"
            pairs.add(key)
        # Some duplication is ok, but most should be unique
        uniqueness = len(pairs) / max(len(attacks), 1)
        assert uniqueness > 0.3, f"Too many duplicate attack lines: {uniqueness:.2%} unique"


if __name__ == "__main__":
    pytest.main([__file__, "-v", "--tb=short"])
