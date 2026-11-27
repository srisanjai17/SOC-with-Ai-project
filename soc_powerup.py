"""
SOC with AI — Power Engine v2 (Aegis Power Pack)
================================================
New detection engines exposed over /api/v2:

  - DGA detector          entropy + vowel-ratio scoring of domains
  - Beacon detector       C2 periodicity via connection-interval CV
  - Spray detector        password spraying (many users / few attempts each)
  - Travel detector       impossible-travel (haversine speed check)
  - Honeytoken decoys     canary credentials / files / URLs
  - Composite risk score  0-100 with verdicts + MITRE mapping + actions

Integration (ONE line):

    from soc_powerup import attach_power
    attach_power(app)

NOTE: _require_session() is a transport-level check (session cookie / bearer
token presence). For hard enforcement, swap in your existing `require_auth`
dependency from src.api.auth — see SECURITY_UPGRADE_REPORT.md.
"""

from __future__ import annotations

import math
import re
import threading
import time
import uuid
from collections import defaultdict, deque
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel

__all__ = ["attach_power", "PowerEngine"]

_SEV_BASE = {"critical": 1.0, "high": 0.75, "medium": 0.5, "low": 0.25, "info": 0.1}


# ── Detection engines ────────────────────────────────────────────


class _DGADetector:
    _COMMON = {"google.com", "www.google.com", "microsoft.com", "login.microsoftonline.com",
               "cloudflare.com", "github.com", "pypi.org", "files.pythonhosted.org",
               "pool.ntp.org", "update.microsoft.com", "accounts.google.com",
               "cdn.jsdelivr.net", "registry.npmjs.org", "apple.com", "ubuntu.com",
               "amazonaws.com", "windowsupdate.com", "digicert.com", "sectigo.com"}

    @staticmethod
    def _shannon(s: str) -> float:
        if not s:
            return 0.0
        freq: dict[str, int] = defaultdict(int)
        for c in s:
            freq[c] += 1
        n = len(s)
        return -sum((c / n) * math.log2(c / n) for c in freq.values())

    def score(self, domain: str | None) -> float:
        if not domain:
            return 0.0
        d = domain.lower().strip().rstrip(".")
        if d in self._COMMON or d.endswith(".local") or d.endswith(".lan"):
            return 0.0
        labels = d.split(".")
        candidates = labels[:-1] if len(labels) > 1 else labels
        name = max(candidates, key=len) if candidates else d
        if len(name) < 4:
            return 0.0
        entropy = self._shannon(name)
        vowel_ratio = sum(1 for c in name if c in "aeiou") / len(name)
        digit_ratio = sum(c.isdigit() for c in name) / len(name)
        s = entropy / 4.4 * 0.55 + (1 - min(vowel_ratio * 2.2, 1.0)) * 0.30 + min(digit_ratio * 3, 1.0) * 0.15
        if len(name) >= 8 and vowel_ratio > 0.25:
            s *= 0.7  # long pronounceable names are usually legit
        return round(min(max(s, 0.0), 1.0), 3)


class _BeaconDetector:
    """Flags C2 beaconing via low jitter (coefficient of variation) in
    connection intervals. Catches both fast (10-60s) and low-and-slow (>1h)
    beacons."""

    def __init__(self, min_events: int = 8):
        self.min_events = min_events
        self._flows: dict[tuple, deque] = defaultdict(lambda: deque(maxlen=200))
        self._lock = threading.Lock()

    def observe(self, key: tuple, ts: float) -> tuple[float, bool]:
        with self._lock:
            q = self._flows[key]
            q.append(ts)
            if len(q) < self.min_events:
                return 0.0, False
            ts_sorted = sorted(q)
        intervals = [b - a for a, b in zip(ts_sorted, ts_sorted[1:]) if b > a]
        if len(intervals) < self.min_events - 1:
            return 0.0, False
        mean = sum(intervals) / len(intervals)
        if mean <= 0:
            return 0.0, False
        cv = math.sqrt(sum((i - mean) ** 2 for i in intervals) / len(intervals)) / mean
        if cv <= 0.08:
            score = 1.0
        elif cv <= 0.15:
            score = 0.8
        elif cv <= 0.30:
            score = 0.5
        else:
            score = max(0.0, 1.0 - cv)
        if mean > 86400:  # very slow beacon is weaker evidence
            score *= 0.5
        return round(score, 3), cv <= 0.15


class _SprayDetector:
    def __init__(self, distinct_threshold: int = 8, max_attempts_per_user: float = 3.0):
        self.distinct_threshold = distinct_threshold
        self.max_attempts_per_user = max_attempts_per_user
        self._by_ip: dict[str, dict] = defaultdict(
            lambda: {"users": set(), "attempts": defaultdict(int), "last_alert": 0.0})
        self._lock = threading.Lock()

    def observe(self, ip: str, user: str, success: bool, ts: float) -> tuple[float, bool, int]:
        with self._lock:
            st = self._by_ip[ip]
            if success:
                st["users"].discard(user)
                return 0.0, False, 0
            st["users"].add(user)
            st["attempts"][user] += 1
            distinct = len(st["users"])
            avg = sum(st["attempts"].values()) / max(1, len(st["attempts"]))
            if distinct >= self.distinct_threshold and avg <= self.max_attempts_per_user:
                if ts - st["last_alert"] > 900:  # re-alert cooldown
                    st["last_alert"] = ts
                    return round(min(1.0, distinct / 20 + avg * 0.1), 3), True, distinct
            return 0.0, False, distinct


class _TravelDetector:
    THRESH_KMH = 900.0

    def __init__(self):
        self._last: dict[str, tuple] = {}
        self._lock = threading.Lock()

    @staticmethod
    def _haversine(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
        r = 6371.0
        p1, p2 = math.radians(lat1), math.radians(lat2)
        dp, dl = math.radians(lat2 - lat1), math.radians(lon2 - lon1)
        a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
        return 2 * r * math.asin(math.sqrt(a))

    def observe(self, user: str, lat: float, lon: float, ts: float) -> tuple[float, bool]:
        with self._lock:
            prev = self._last.get(user)
            self._last[user] = (lat, lon, ts)
        if not prev:
            return 0.0, False
        plat, plon, pts = prev
        gap_s = ts - pts
        if gap_s < 300:
            return 0.0, False
        speed = self._haversine(plat, plon, lat, lon) / (gap_s / 3600.0)
        if speed > self.THRESH_KMH:
            return round(min(1.0, (speed - self.THRESH_KMH) / self.THRESH_KMH + 0.5), 3), True
        return 0.0, False


class _HoneytokenManager:
    """Decoy credentials / files / URLs. Any event that merely references a
    decoy is a near-certain intrusion signal."""

    def __init__(self):
        self._tokens: dict[str, dict] = {}
        self._hits: deque = deque(maxlen=1000)
        self._cooldown: dict[str, float] = {}
        self._lock = threading.Lock()

    def create(self, kind: str, value: str, note: str = "") -> dict:
        tok = {"id": uuid.uuid4().hex[:12], "kind": kind, "value": value,
               "note": note, "created": time.time()}
        with self._lock:
            self._tokens[tok["id"]] = tok
        return tok

    def check(self, event: dict, ts: float) -> list[dict]:
        try:
            hay = str(event).lower()
        except Exception:
            return []
        hits = []
        with self._lock:
            for tid, tok in self._tokens.items():
                v = tok["value"].lower()
                if v and v in hay and ts - self._cooldown.get(tid, 0.0) > 60:
                    self._cooldown[tid] = ts
                    hit = {"ts": ts, "token_id": tid, "kind": tok["kind"],
                           "value": tok["value"], "note": tok["note"]}
                    self._hits.append(hit)
                    hits.append(hit)
        return hits


# ── Composite engine ─────────────────────────────────────────────


class PowerEngine:
    def __init__(self):
        self.dga = _DGADetector()
        self.beacon = _BeaconDetector()
        self.spray = _SprayDetector()
        self.travel = _TravelDetector()
        self.honey = _HoneytokenManager()
        self._findings: deque = deque(maxlen=5000)
        self._intel: dict[str, dict] = defaultdict(
            lambda: {"events": 0, "max_risk": 0, "last_seen": 0.0})
        self._lock = threading.Lock()
        self.started = time.time()

    def ingest(self, event: dict) -> dict:
        ts = float(event.get("ts") or time.time())
        findings: list[dict] = []

        def add(engine: str, severity: str, message: str, mitre: str, indicator=None):
            f = {"ts": ts, "engine": engine, "severity": severity,
                 "message": message, "mitre": mitre, "indicator": indicator}
            findings.append(f)
            self._findings.append(f)

        # DGA
        domain = event.get("domain")
        if not domain and event.get("url"):
            m = re.search(r"https?://([^/]+)", str(event["url"]))
            domain = m.group(1) if m else None
        dga_s = self.dga.score(domain)
        if dga_s >= 0.75:
            add("dga", "high", f"domain '{domain}' looks algorithmically generated (DGA)", "T1568.002", domain)
        elif dga_s >= 0.60:
            add("dga", "medium", f"domain '{domain}' has DGA-like characteristics", "T1568.002", domain)

        # Beaconing
        beacon_s = 0.0
        if event.get("src_ip") and (event.get("dst_ip") or domain):
            key = (event["src_ip"], event.get("dst_ip") or domain, event.get("dst_port") or 0)
            beacon_s, periodic = self.beacon.observe(key, ts)
            if periodic:
                add("beacon", "high",
                    f"periodic connection pattern {key[0]} -> {key[1]}:{key[2]} (possible C2 beacon)",
                    "T1071.001", event["src_ip"])

        # Password spraying
        spray_s, spray_hit, distinct = 0.0, False, 0
        if event.get("src_ip") and event.get("user"):
            spray_s, spray_hit, distinct = self.spray.observe(
                event["src_ip"], event["user"], bool(event.get("success", True)), ts)
            if spray_hit:
                add("spray", "critical",
                    f"password spraying from {event['src_ip']} across {distinct} accounts",
                    "T1110.003", event["src_ip"])

        # Impossible travel
        travel_s = 0.0
        if event.get("user") and event.get("geo"):
            try:
                lat, lon = float(event["geo"][0]), float(event["geo"][1])
                travel_s, travel_hit = self.travel.observe(event["user"], lat, lon, ts)
                if travel_hit:
                    add("travel", "high",
                        f"impossible travel for '{event['user']}' (>900 km/h between events)",
                        "T1078", event["user"])
            except (TypeError, ValueError, IndexError):
                pass

        # Honeytokens
        honey_hits = self.honey.check(event, ts)
        for h in honey_hits:
            add("honeytoken", "critical",
                f"honeytoken '{h['value']}' touched ({h['kind']}) — attacker is inside",
                "DECOY", h["value"])

        # Composite risk
        base = _SEV_BASE.get(str(event.get("severity", "")).lower(), 0.35)
        intel = 1.0 if event.get("threat_intel_match") else 0.0
        behavior = max(spray_s, travel_s, 1.0 if honey_hits else 0.0)
        risk = 100 * (0.30 * base + 0.20 * dga_s + 0.20 * beacon_s + 0.15 * behavior + 0.15 * intel)
        bonus = sum({"low": 3, "medium": 5, "high": 8, "critical": 15}.get(f["severity"], 0)
                    for f in findings)
        risk += bonus
        if honey_hits:
            risk = max(risk, 95.0)
        risk = int(min(100, max(0, round(risk))))
        verdict = "BLOCK" if risk >= 85 else "INVESTIGATE" if risk >= 65 else "MONITOR" if risk >= 40 else "LOG"

        with self._lock:
            for ind in {event.get("src_ip"), event.get("user"), domain} - {None}:
                ent = self._intel[ind]
                ent["events"] += 1
                ent["max_risk"] = max(ent["max_risk"], risk)
                ent["last_seen"] = ts

        actions: list[str] = []
        if verdict == "BLOCK":
            actions += ["block source at firewall", "isolate affected host", "force credential reset"]
        elif verdict == "INVESTIGATE":
            actions += ["open incident", "pull forensic timeline", "hunt for related IOCs"]
        elif verdict == "MONITOR":
            actions += ["raise observation priority", "correlate with threat intel"]

        return {"risk": risk, "verdict": verdict,
                "contributors": {"severity_base": round(base, 2), "dga": dga_s, "beacon": beacon_s,
                                 "spray": spray_s, "travel": travel_s, "intel": intel},
                "findings": findings, "recommended_actions": actions, "ts": ts}

    def stats(self) -> dict:
        with self._lock:
            by_engine: dict[str, int] = defaultdict(int)
            for f in self._findings:
                by_engine[f["engine"]] += 1
            top = sorted(self._intel.items(), key=lambda kv: kv[1]["max_risk"], reverse=True)[:10]
            return {"uptime_seconds": round(time.time() - self.started),
                    "findings_total": len(self._findings),
                    "findings_by_engine": dict(by_engine),
                    "tracked_indicators": len(self._intel),
                    "top_risky": [{"indicator": k, **v} for k, v in top],
                    "honeytokens": len(self.honey._tokens),
                    "honeytoken_hits": len(self.honey._hits)}


# ── API surface ──────────────────────────────────────────────────

_ENGINE = PowerEngine()
router = APIRouter(prefix="/api/v2", tags=["aegis-power"])


def _require_session(request: Request) -> bool:
    if request.cookies.get("soc_session") or \
       request.headers.get("authorization", "").lower().startswith("bearer "):
        return True
    raise HTTPException(status_code=401, detail="authentication required")


class EventIn(BaseModel):
    ts: float | None = None
    src_ip: str | None = None
    dst_ip: str | None = None
    dst_port: int | None = None
    user: str | None = None
    domain: str | None = None
    url: str | None = None
    geo: list[float] | None = None
    success: bool = True
    severity: str | None = None
    threat_intel_match: bool = False
    raw: dict[str, Any] = {}


class HoneytokenIn(BaseModel):
    kind: str  # file | credential | url | canary
    value: str
    note: str = ""


@router.get("/engines", dependencies=[Depends(_require_session)])
def engines():
    return _ENGINE.stats()


@router.post("/analyze", dependencies=[Depends(_require_session)])
def analyze(ev: EventIn):
    return _ENGINE.ingest(ev.model_dump())


@router.post("/events", dependencies=[Depends(_require_session)])
def events(evs: list[EventIn]):
    results = [_ENGINE.ingest(e.model_dump()) for e in evs]
    flagged = [r for r in results if r["findings"]]
    return {"processed": len(results), "flagged": len(flagged),
            "max_risk": max((r["risk"] for r in results), default=0),
            "results": results if len(results) <= 50 else results[:50]}


@router.get("/risk/{indicator}", dependencies=[Depends(_require_session)])
def risk(indicator: str):
    ent = _ENGINE._intel.get(indicator)
    if ent:
        return {"indicator": indicator, **ent}
    return {"indicator": indicator, "events": 0, "max_risk": 0, "last_seen": None}


@router.post("/honeytokens", dependencies=[Depends(_require_session)])
def create_ht(ht: HoneytokenIn):
    return _ENGINE.honey.create(ht.kind, ht.value, ht.note)


@router.get("/honeytokens", dependencies=[Depends(_require_session)])
def list_ht():
    with _ENGINE.honey._lock:
        return list(_ENGINE.honey._tokens.values())


@router.get("/honeytokens/hits", dependencies=[Depends(_require_session)])
def ht_hits():
    return list(_ENGINE.honey._hits)


def attach_power(app):
    """Mount the Power Engine v2 router onto the existing app."""
    app.include_router(router)
    app.state.aegis_power = _ENGINE
    return app
