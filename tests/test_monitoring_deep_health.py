"""
SOC with AI — `/api/monitoring/health/deep` probe unit tests.

This is the deep counterpart to the lightweight `/api/dashboard/health` probe,
and it gets the same unit-test treatment: every subsystem is exercised
individually in its **healthy** state and in its **failure** state, so the
overall/status semantics are locked down probe by probe.

The endpoint probes seven subsystems:

    1. system         4. watchdog       7. threat_intel
    2. database       5. playbooks
    3. ai_classifier  6. heatmap

Contract:

  * every probe is isolated — one raising never fails the request (never 5xx)
  * a raising probe → `status: "degraded"` + a truncated `error`
  * all healthy → overall `"healthy"`; any degraded → overall `"degraded"`
  * the response contains exactly the declared seven probes

Subsystems are monkeypatched *at their real call sites* (module attributes),
so no `builtins.__import__` interception is involved: these tests break the
same code paths the running server uses. Three tests deliberately run against
the **real** modules — those are the regression guards for the bug where
`ai_classifier`, `database` and `watchdog` were permanently `degraded` because
the endpoint called APIs that do not exist.

Usage:
    python -m pytest tests/test_monitoring_deep_health.py -v
"""

import time

import pytest
from fastapi.testclient import TestClient

from src.api.routes import app
from src.api.routers.monitoring import DEEP_HEALTH_PROBES

client = TestClient(app)

ENDPOINT = "/api/monitoring/health/deep"

PROBES = tuple(DEEP_HEALTH_PROBES)
VALID_PROBE_STATUSES = frozenset({"healthy", "degraded"})
VALID_OVERALL_STATUSES = frozenset({"healthy", "degraded", "unhealthy"})

# Detail fields each probe must report when healthy.
PROBE_DETAIL_FIELDS = {
    "system": ("memory_percent", "cpu_percent", "uptime_seconds"),
    "database": ("size_mb",),
    "ai_classifier": ("trained",),
    "watchdog": ("devices",),
    "playbooks": ("total",),
    "heatmap": ("total_events",),
    "threat_intel": ("ioc_count",),
}


# ── Fakes ──────────────────────────────────────────────────────────────

class _Raises:
    """Any attribute access raises — stands in for a broken subsystem."""

    def __init__(self, message="simulated subsystem failure"):
        self._message = message

    def __getattr__(self, item):
        raise RuntimeError(self._message)


class FakeMemory:
    def __init__(self, percent=45.0):
        self.percent = percent
        self.available = 8 * 1024 ** 3


class FakeDatabase:
    def get_health(self):
        return {"status": "healthy", "size_mb": 1.5, "counts": {"alerts": 3}}


class FakeClassifier:
    def get_stats(self):
        return {"trained": True, "model_version": "cnn-rnn-v1"}


class FakeWatchdog:
    def get_devices(self):
        return [{"ip": "10.0.0.1"}, {"ip": "10.0.0.2"}]


class FakePlaybookEngine:
    def initialize(self):
        return None

    def get_stats(self):
        return {"total_playbooks": 12, "active_playbooks": 5}


class FakeHeatmap:
    def get_summary(self):
        return {"total_events": 42, "suspicious_events": 7}


class FakeThreatIntel:
    def get_iocs(self, limit=1):
        return [{"type": "ip", "value": "203.0.113.9"}][:limit]


# ── Fixtures ───────────────────────────────────────────────────────────

def _deep():
    """GET the deep health endpoint and return the parsed payload."""
    resp = client.get(ENDPOINT)
    assert resp.status_code == 200, resp.text
    return resp.json()


def _patch_healthy(monkeypatch):
    """Point all seven probes at working fakes."""
    monkeypatch.setattr("psutil.virtual_memory", lambda: FakeMemory(45.0))
    monkeypatch.setattr("psutil.cpu_percent", lambda interval=0.1: 12.5)
    monkeypatch.setattr("src.db.database.db", FakeDatabase())
    monkeypatch.setattr(
        "src.ml.traffic_classifier.traffic_classifier", FakeClassifier(),
    )
    monkeypatch.setattr("src.api.shared.get_watchdog", lambda: FakeWatchdog())
    monkeypatch.setattr(
        "src.automation.playbook_engine.playbook_engine", FakePlaybookEngine(),
    )
    monkeypatch.setattr("src.network.heatmap.threat_heatmap", FakeHeatmap())
    monkeypatch.setattr(
        "src.intelligence.threat_intel_engine.threat_intel_engine",
        FakeThreatIntel(),
    )


@pytest.fixture
def healthy_deep(monkeypatch):
    """All seven probes healthy."""
    _patch_healthy(monkeypatch)
    return None


# Per-probe breakers: one targeted failure each, at the real call site.
PROBE_BREAKERS = {
    "system": lambda mp: mp.setattr(
        "psutil.virtual_memory",
        lambda: (_ for _ in ()).throw(RuntimeError("psutil unavailable")),
    ),
    "database": lambda mp: mp.setattr("src.db.database.db", _Raises("db down")),
    "ai_classifier": lambda mp: mp.setattr(
        "src.ml.traffic_classifier.traffic_classifier", _Raises("model down"),
    ),
    "watchdog": lambda mp: mp.setattr(
        "src.api.shared.get_watchdog", lambda: _Raises("watchdog down"),
    ),
    "playbooks": lambda mp: mp.setattr(
        "src.automation.playbook_engine.playbook_engine", _Raises("engine down"),
    ),
    "heatmap": lambda mp: mp.setattr(
        "src.network.heatmap.threat_heatmap", _Raises("heatmap down"),
    ),
    "threat_intel": lambda mp: mp.setattr(
        "src.intelligence.threat_intel_engine.threat_intel_engine",
        _Raises("intel down"),
    ),
}


# ── Probe set contract ─────────────────────────────────────────────────

class TestProbeSetContract:
    """The probe set is part of the contract, not an implementation detail."""

    def test_declares_exactly_seven_probes(self):
        assert len(PROBES) == 7, (
            f"deep health must probe 7 subsystems, found {len(PROBES)}: {PROBES}"
        )

    def test_declared_probes_are_unique(self):
        assert len(set(PROBES)) == len(PROBES)

    def test_response_contains_exactly_the_declared_probes(self):
        checks = _deep()["checks"]
        assert set(checks) == set(PROBES), (
            f"response probes {sorted(checks)} != declared {sorted(PROBES)}"
        )

    def test_every_probe_declares_detail_fields(self):
        assert set(PROBE_DETAIL_FIELDS) == set(PROBES)

    @pytest.mark.parametrize("probe", PROBES)
    def test_probe_present(self, probe):
        assert probe in _deep()["checks"]


# ── Access & top-level shape ───────────────────────────────────────────

class TestAccessAndShape:
    """Reachable with no session, stable JSON envelope."""

    def test_public_no_auth_required(self):
        resp = client.get(ENDPOINT)
        assert resp.status_code == 200
        assert resp.headers["content-type"].startswith("application/json")

    def test_top_level_keys_are_exact(self):
        assert set(_deep()) == {"status", "checks", "timestamp"}

    def test_overall_status_uses_valid_vocabulary(self):
        assert _deep()["status"] in VALID_OVERALL_STATUSES

    def test_timestamp_is_recent(self):
        assert abs(time.time() - _deep()["timestamp"]) < 60

    def test_timestamp_advances(self):
        first = _deep()["timestamp"]
        second = _deep()["timestamp"]
        assert second >= first

    @pytest.mark.parametrize("probe", PROBES)
    def test_probe_status_uses_valid_vocabulary(self, probe):
        assert _deep()["checks"][probe]["status"] in VALID_PROBE_STATUSES


# ── All-healthy behaviour ──────────────────────────────────────────────

class TestAllProbesHealthy:
    """With every subsystem working the endpoint must report healthy overall."""

    def test_overall_is_healthy(self, healthy_deep):
        assert _deep()["status"] == "healthy"

    @pytest.mark.parametrize("probe", PROBES)
    def test_probe_is_healthy(self, healthy_deep, probe):
        assert _deep()["checks"][probe]["status"] == "healthy"

    @pytest.mark.parametrize("probe", PROBES)
    def test_healthy_probe_has_no_error_field(self, healthy_deep, probe):
        assert "error" not in _deep()["checks"][probe]

    @pytest.mark.parametrize("probe", PROBES)
    def test_probe_reports_its_detail_fields(self, healthy_deep, probe):
        check = _deep()["checks"][probe]
        for field in PROBE_DETAIL_FIELDS[probe]:
            assert field in check, f"{probe} probe missing '{field}'"

    def test_system_probe_reflects_psutil(self, healthy_deep):
        system = _deep()["checks"]["system"]
        assert system["memory_percent"] == pytest.approx(45.0)
        assert system["cpu_percent"] == pytest.approx(12.5)
        assert system["uptime_seconds"] >= 0

    def test_database_probe_reports_size(self, healthy_deep):
        assert _deep()["checks"]["database"]["size_mb"] == pytest.approx(1.5)

    def test_ai_classifier_probe_reports_trained(self, healthy_deep):
        assert _deep()["checks"]["ai_classifier"]["trained"] is True

    def test_watchdog_probe_reports_device_count(self, healthy_deep):
        assert _deep()["checks"]["watchdog"]["devices"] == 2

    def test_playbooks_probe_reports_total(self, healthy_deep):
        assert _deep()["checks"]["playbooks"]["total"] == 12

    def test_heatmap_probe_reports_events(self, healthy_deep):
        assert _deep()["checks"]["heatmap"]["total_events"] == 42

    def test_threat_intel_probe_reports_ioc_count(self, healthy_deep):
        assert _deep()["checks"]["threat_intel"]["ioc_count"] == 1


# ── Per-probe failure semantics ────────────────────────────────────────

class TestProbeFailureIsolation:
    """Each probe failing alone must degrade itself and the overall status."""

    @pytest.mark.parametrize("probe", PROBES)
    def test_failing_probe_reports_degraded(self, healthy_deep, monkeypatch, probe):
        PROBE_BREAKERS[probe](monkeypatch)
        assert _deep()["checks"][probe]["status"] == "degraded"

    @pytest.mark.parametrize("probe", PROBES)
    def test_failing_probe_reports_an_error(self, healthy_deep, monkeypatch, probe):
        PROBE_BREAKERS[probe](monkeypatch)
        check = _deep()["checks"][probe]
        assert check.get("error"), f"{probe} degraded without an error message"

    @pytest.mark.parametrize("probe", PROBES)
    def test_failing_probe_degrades_overall(self, healthy_deep, monkeypatch, probe):
        PROBE_BREAKERS[probe](monkeypatch)
        assert _deep()["status"] == "degraded"

    @pytest.mark.parametrize("probe", PROBES)
    def test_one_failure_leaves_other_probes_healthy(
        self, healthy_deep, monkeypatch, probe,
    ):
        PROBE_BREAKERS[probe](monkeypatch)
        checks = _deep()["checks"]
        others = [p for p in PROBES if p != probe]
        unhealthy = [p for p in others if checks[p]["status"] != "healthy"]
        assert not unhealthy, f"breaking {probe} also degraded {unhealthy}"

    @pytest.mark.parametrize("probe", PROBES)
    def test_failing_probe_still_returns_200(self, healthy_deep, monkeypatch, probe):
        PROBE_BREAKERS[probe](monkeypatch)
        assert client.get(ENDPOINT).status_code == 200

    def test_every_probe_broken_still_returns_200(self, monkeypatch):
        """The worst case must still answer — a 5xx here hides the real fault."""
        for breaker in PROBE_BREAKERS.values():
            breaker(monkeypatch)
        resp = client.get(ENDPOINT)
        assert resp.status_code == 200
        data = resp.json()
        assert data["status"] == "degraded"
        assert set(data["checks"]) == set(PROBES)
        assert all(c["status"] == "degraded" for c in data["checks"].values())

    def test_error_message_is_truncated(self, healthy_deep, monkeypatch):
        monkeypatch.setattr(
            "src.automation.playbook_engine.playbook_engine", _Raises("x" * 500),
        )
        error = _deep()["checks"]["playbooks"]["error"]
        assert len(error) <= 200, f"error not truncated: {len(error)} chars"

    def test_multiple_failures_are_all_reported(self, healthy_deep, monkeypatch):
        PROBE_BREAKERS["database"](monkeypatch)
        PROBE_BREAKERS["threat_intel"](monkeypatch)
        checks = _deep()["checks"]
        assert checks["database"]["status"] == "degraded"
        assert checks["threat_intel"]["status"] == "degraded"
        assert checks["watchdog"]["status"] == "healthy"


# ── Overall status semantics ───────────────────────────────────────────

class TestOverallStatusSemantics:
    """Overall status is derived from the probe statuses and nothing else."""

    def test_all_healthy_is_healthy(self, healthy_deep):
        data = _deep()
        assert all(c["status"] == "healthy" for c in data["checks"].values())
        assert data["status"] == "healthy"

    def test_single_degraded_is_degraded(self, healthy_deep, monkeypatch):
        PROBE_BREAKERS["watchdog"](monkeypatch)
        assert _deep()["status"] == "degraded"

    def test_never_reports_unhealthy_from_degraded_probes(self, monkeypatch):
        """Probes only degrade; they never escalate to unhealthy on their own."""
        for breaker in PROBE_BREAKERS.values():
            breaker(monkeypatch)
        assert _deep()["status"] != "unhealthy"

    def test_status_is_a_non_empty_string(self, healthy_deep):
        status = _deep()["status"]
        assert isinstance(status, str) and status

    def test_checks_is_a_dict_of_dicts(self, healthy_deep):
        checks = _deep()["checks"]
        assert isinstance(checks, dict)
        assert all(isinstance(v, dict) for v in checks.values())


# ── Regression guards against the real subsystems ──────────────────────
#
# These run unstubbed. Three probes used to report `degraded` on every single
# call because the endpoint invoked APIs that do not exist:
#   * database     -> db.execute("SELECT 1")            (Database has no execute)
#   * ai_classifier-> traffic_classifier.classifier     (module exports traffic_classifier)
#   * watchdog     -> src.network.watchdog.get_watchdog (lives in src.api.shared)
# Each test below fails loudly if any of those mistakes comes back.

class TestRealSubsystemsAreReachable:
    """Unstubbed probes must resolve against the modules that exist today."""

    @pytest.mark.parametrize(
        "probe", ["database", "ai_classifier", "watchdog"],
    )
    def test_previously_broken_probe_is_healthy(self, probe):
        check = _deep()["checks"][probe]
        assert check["status"] == "healthy", (
            f"{probe} probe is degraded against the real subsystem: "
            f"{check.get('error')}"
        )

    def test_all_probes_resolve_against_real_subsystems(self):
        degraded = {
            name: check.get("error")
            for name, check in _deep()["checks"].items()
            if check["status"] != "healthy"
        }
        assert not degraded, f"deep health degraded in this environment: {degraded}"

    def test_ai_probe_reports_boolean_trained_flag(self):
        """`trained` must always be a bool, never a missing attribute."""
        assert isinstance(_deep()["checks"]["ai_classifier"]["trained"], bool)

    def test_watchdog_probe_reports_an_integer_count(self):
        devices = _deep()["checks"]["watchdog"]["devices"]
        assert isinstance(devices, int) and devices >= 0
