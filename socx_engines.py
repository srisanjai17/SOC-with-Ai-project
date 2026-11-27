"""
SOC-X Advanced Detection Engines v1.0
=====================================
Next-generation detection layer that drops onto the existing FastAPI app.
Each engine consumes generic security events (dicts) and emits findings
with MITRE ATT&CK mappings. Pure stdlib — zero new dependencies.

Engines
-------
  1. DNSTunnelDetector     entropy/length/NXDOMAIN-ratio DNS tunneling
  2. JA3AnomalyDetector    unknown TLS fingerprints on sensitive ports
  3. KerberoastingDetector RC4 TGS bursts on unusual service accounts
  4. ProcessInjectionDet.  hollowing / remote-thread injection chains
  5. EntropyPayloadAnaly.  base64 shells, embedded PE blobs, encoders
  6. FastFluxDetector      domain -> many IPs, low-TTL rotation
  7. WebshellDetector      rare POSTs to static paths, eval/cmd URIs
  8. LateralMovementGraph  auth-graph fan-out & pass-the-hash patterns

Usage
-----
    from socx_engines import AdvancedEngine
    eng = AdvancedEngine()
    result = eng.ingest({...event dict...})
"""

from __future__ import annotations

import base64
import binascii
import math
import re
import threading
import time
from collections import defaultdict, deque
from typing import Any

__all__ = ["AdvancedEngine", "shannon_entropy"]


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq: dict[str, int] = defaultdict(int)
    for c in s:
        freq[c] += 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in freq.values())


_B64_RE = re.compile(r"(?<![A-Za-z0-9+/=])([A-Za-z0-9+/]{60,}={0,2})(?![A-Za-z0-9+/=])")
_URL_RE = re.compile(r"https?://[^\s'\"<>]+", re.I)
_PEXECS = (b"MZ\x90\x00", b"MZP\x00", b"\x7fELF")


class _DNSTunnelDetector:
    def __init__(self, window: int = 300, min_queries: int = 20):
        self.window = window
        self.min_queries = min_queries
        self._q: dict[str, deque] = defaultdict(lambda: deque(maxlen=500))

    def observe(self, src_ip: str, qname: str, qtype: str, rcode: str,
                ts: float) -> tuple[float, str | None]:
        q = self._q[src_ip]
        q.append((ts, qname.lower(), qtype.upper(), rcode.upper()))
        while q and ts - q[0][0] > self.window:
            q.popleft()
        if len(q) < self.min_queries:
            return 0.0, None
        names = [n for _, n, _, _ in q]
        longest_label = max(
            (max((len(l) for l in n.split(".")[:-2]), default=0) for n in names),
            default=0)
        avg_len = sum(len(n) for n in names) / len(names)
        ent = sum(shannon_entropy(max(n.split(".")[:-2], key=len, default="")) for n in names) / len(names)
        nx = sum(1 for _, _, _, r in q if r in ("NXDOMAIN", "3")) / len(q)
        txt = sum(1 for _, _, t, _ in q if t in ("TXT", "NULL", "CNAME")) / len(q)
        score = 0.0
        if longest_label >= 52:            score += 0.35
        if avg_len >= 60:                  score += 0.25
        if ent >= 3.8:                     score += 0.25
        if nx >= 0.30:                     score += 0.10
        if txt >= 0.40:                    score += 0.05
        if score >= 0.45:
            return round(min(score, 1.0), 3), names[-1]
        return 0.0, None


class _JA3AnomalyDetector:
    SENSITIVE_PORTS = {636, 989, 990, 3389, 5986, 8443}

    def __init__(self):
        self._seen: dict[str, set] = defaultdict(set)
        self._alerted: dict[tuple, float] = {}
        self._lock = threading.Lock()

    def observe(self, src_ip: str, dst_port: int, ja3: str, ts: float) -> tuple[float, str | None]:
        key = f"{src_ip}:{dst_port}"
        with self._lock:
            known = self._seen[key]
            first = not known
            is_new = ja3 not in known
            known.add(ja3)
        if first:
            return 0.0, None  # learning
        if not is_new:
            return 0.0, None
        score = 0.7
        note = f"new JA3 {ja3[:16]} on {key}"
        if dst_port in self.SENSITIVE_PORTS:
            score = 0.9
            note += " (sensitive port)"
        k = (key, ja3)
        if ts - self._alerted.get(k, 0.0) < 3600:
            return 0.0, None
        self._alerted[k] = ts
        return score, note


class _KerberoastingDetector:
    def __init__(self, burst: int = 6, window: int = 300):
        self.burst, self.window = burst, window
        self._q: dict[str, deque] = defaultdict(lambda: deque(maxlen=200))

    def observe(self, src_ip: str, user: str, service: str, etype: str,
                ts: float) -> tuple[float, str | None]:
        if "RC4" not in etype.upper() and "23" != str(etype):
            return 0.0, None
        if service.lower().startswith(("krbtgt", "host/")):
            return 0.0, None
        q = self._q[src_ip]
        q.append((ts, user, service))
        while q and ts - q[0][0] > self.window:
            q.popleft()
        svcs = {s for _, _, s in q}
        if len(q) >= self.burst and len(svcs) >= self.burst - 1:
            return 0.9, f"{len(q)} RC4 TGS requests to {len(svcs)} services from {src_ip}"
        return 0.0, None


class _ProcessInjectionDetector:
    CHAINS = [
        (re.compile(r"virtualallocex", re.I), re.compile(r"writeprocessmemory", re.I),
         re.compile(r"createremotethread", re.I), "classic remote-thread injection"),
        (re.compile(r"ntmapviewofsection", re.I), re.compile(r"ntwritevirtualmemory", re.I),
         re.compile(r"ntcreatethreadex", re.I), "section-mapping injection"),
        (re.compile(r"setthreadcontext", re.I), re.compile(r"queueuserapc", re.I),
         re.compile(r"resumethread", re.I), "thread-hijack/APC injection"),
    ]

    def observe(self, proc: str, apis: list[str]) -> tuple[float, str | None]:
        blob = " ".join(apis)
        score, why = 0.0, None
        for a, b, c, label in self.CHAINS:
            if a.search(blob) and b.search(blob) and c.search(blob):
                score, why = 0.95, f"{label} API chain in {proc}"
                break
        if score == 0.0 and re.search(r"hollow", blob, re.I):
            score, why = 0.85, f"process hollowing indicators in {proc}"
        return score, why


class _EntropyPayloadAnalyzer:
    def analyze(self, payload: str) -> tuple[float, str | None]:
        score, why = 0.0, None
        for blob in _B64_RE.findall(payload):
            try:
                raw = base64.b64decode(blob + "=" * (-len(blob) % 4))
            except (binascii.Error, ValueError):
                continue
            if len(raw) < 32:
                continue
            ent = shannon_entropy_from_bytes(raw)
            if any(raw.startswith(m) for m in _PEXECS):
                return 0.95, "base64-encoded PE executable in payload"
            if ent > 4.6 and re.search(rb"(powershell|cmd|/bin/(ba)?sh)", raw, re.I):
                score, why = max(score, 0.9), "high-entropy encoded shell commands"
            elif ent > 4.8:
                score, why = max(score, 0.7), f"high-entropy blob ({ent:.2f})"
        if re.search(r"-enc(odedcommand)?\s+[A-Za-z0-9+/=]{40,}", payload, re.I):
            score, why = max(score, 0.9), "PowerShell -EncodedCommand usage"
        if re.search(r"frombase64string", payload, re.I):
            score = max(score, 0.6)
        return score, why


def shannon_entropy_from_bytes(b: bytes) -> float:
    if not b:
        return 0.0
    freq: dict[int, int] = defaultdict(int)
    for c in b:
        freq[c] += 1
    n = len(b)
    return -sum((c / n) * math.log2(c / n) for c in freq.values())


class _FastFluxDetector:
    def __init__(self, window: int = 1800):
        self.window = window
        self._dom: dict[str, deque] = defaultdict(lambda: deque(maxlen=100))

    def observe(self, domain: str, answers: list[str], ttl: int, ts: float) -> tuple[float, str | None]:
        d = domain.lower().rstrip(".")
        q = self._dom[d]
        q.append((ts, tuple(sorted(answers)), ttl))
        while q and ts - q[0][0] > self.window:
            q.popleft()
        if len(q) < 4:
            return 0.0, None
        ips = {ip for _, a, _ in q for ip in a}
        avg_ttl = sum(t for _, _, t in q) / len(q)
        score = 0.0
        if len(ips) >= 4:
            score += 0.5
        if avg_ttl <= 60:
            score += 0.3
        if len(ips) / len(q) > 0.8:
            score += 0.2
        if score >= 0.6:
            return round(min(score, 1.0), 3), f"{d}: {len(ips)} IPs / avg TTL {int(avg_ttl)}s"
        return 0.0, None


class _WebshellDetector:
    _URI_BAD = re.compile(r"(=.*(cmd|eval|exec|system|passthru|shell)|\.(jsp|jspx|asp|aspx|php)\?)", re.I)
    _POST_STATIC = re.compile(r"\.(html?|css|js|png|jpg|gif|svg|txt)$", re.I)

    def __init__(self):
        self._seen: dict[str, set] = defaultdict(set)

    def observe(self, src_ip: str, method: str, uri: str, status: int,
                req_len: int, resp_len: int) -> tuple[float, str | None]:
        if self._URI_BAD.search(uri):
            return 0.9, f"suspicious URI {uri[:80]}"
        if method.upper() == "POST" and self._POST_STATIC.search(uri):
            known = self._seen[uri]
            if uri not in known:
                known.add(uri)
                if len(known) == 1:
                    return 0.55, f"POST to static resource {uri[:80]}"
            return 0.75, f"repeat POST to static resource {uri[:80]}"
        if method.upper() == "POST" and req_len <= 200 and resp_len >= 100_000:
            return 0.6, f"tiny POST / large response on {uri[:60]}"
        if status == 200 and re.search(r"(cmd\.exe|/bin/sh|powershell)", uri, re.I):
            return 0.95, f"shell signature in URI {uri[:80]}"
        return 0.0, None


class _LateralMovementGraph:
    def __init__(self):
        self._edges: dict[str, deque] = defaultdict(lambda: deque(maxlen=400))
        self._hashes: dict[str, set] = defaultdict(set)
        self._shares: dict[str, set] = defaultdict(set)

    def observe(self, ts: float, src_host: str, dst_host: str, user: str,
                logon_type: str, ntlm_hash: str | None = None,
                share: str | None = None) -> list[tuple[float, str, str]]:
        hits = []
        e = self._edges[src_host]
        e.append((ts, dst_host, user, logon_type))
        while e and ts - e[0][0] > 3600:
            e.popleft()
        dsts = {d for _, d, _, _ in e}
        if len(dsts) >= 5 and logon_type in ("3", "NETWORK"):
            hits.append((0.85, f"{src_host} touched {len(dsts)} hosts in 1h "
                               f"(possible worm/lateral movement)", "T1021"))
        if ntlm_hash:
            hs = self._hashes[ntlm_hash]
            hs.add(dst_host)
            if len(hs) >= 3:
                hits.append((0.9, f"same NTLM hash used on {len(hs)} hosts "
                                   f"(pass-the-hash)", "T1550.002"))
        if share and share.upper() in ("ADMIN$", "C$", "IPC$"):
            ss = self._shares[src_host]
            if share.upper() not in ss:
                ss.add(share.upper())
                hits.append((0.5, f"{src_host} first access to {share} "
                                   f"on {dst_host}", "T1021.002"))
        return hits


# ── Composite engine ─────────────────────────────────────────────


class AdvancedEngine:
    def __init__(self):
        self.dns = _DNSTunnelDetector()
        self.ja3 = _JA3AnomalyDetector()
        self.kerb = _KerberoastingDetector()
        self.inject = _ProcessInjectionDetector()
        self.entropy = _EntropyPayloadAnalyzer()
        self.flux = _FastFluxDetector()
        self.webshell = _WebshellDetector()
        self.latmov = _LateralMovementGraph()
        self.findings: deque = deque(maxlen=10_000)
        self.events_seen = 0
        self.started = time.time()
        self._lock = threading.Lock()

    def ingest(self, ev: dict[str, Any]) -> dict[str, Any]:
        ts = float(ev.get("ts") or time.time())
        src = ev.get("src_ip") or ev.get("src_host") or "unknown"
        out: list[dict[str, Any]] = []

        def add(engine: str, severity: str, message: str, mitre: str,
                indicator: str | None, score: float):
            out.append({"engine": engine, "severity": severity, "message": message,
                        "mitre": mitre, "indicator": indicator, "score": score})

        # DNS
        if ev.get("dns_qname"):
            s, ind = self.dns.observe(src, ev["dns_qname"], ev.get("dns_qtype", "A"),
                                      ev.get("dns_rcode", "NOERROR"), ts)
            if s:
                add("dns_tunnel", "high" if s < 0.75 else "critical",
                    f"DNS tunneling pattern from {src}", "T1071.004", ind, s)

        # JA3 / TLS
        if ev.get("ja3") and ev.get("dst_port"):
            s, note = self.ja3.observe(src, int(ev["dst_port"]), ev["ja3"], ts)
            if s:
                add("ja3_anomaly", "high", note or "unknown JA3 fingerprint",
                    "T1573", f"{src}:{ev['dst_port']}", s)

        # Kerberos
        if ev.get("event_type") == "kerberos_tgs" and ev.get("service"):
            s, note = self.kerb.observe(src, ev.get("user", "?"), ev["service"],
                                        ev.get("etype", ""), ts)
            if s:
                add("kerberoasting", "critical", note or "RC4 TGS burst",
                    "T1558.003", ev.get("user"), s)

        # Process injection
        if ev.get("process") and ev.get("apis"):
            s, note = self.inject.observe(ev["process"], ev["apis"])
            if s:
                add("proc_injection", "critical", note or "injection chain",
                    "T1055", ev["process"], s)

        # Entropy payloads
        if ev.get("payload"):
            s, note = self.entropy.analyze(str(ev["payload"]))
            if s:
                add("entropy_payload", "high" if s < 0.9 else "critical",
                    note or "suspicious payload", "T1027", src, s)

        # DNS answers / fast flux
        if ev.get("dns_answers"):
            s, note = self.flux.observe(ev.get("dns_qname", "?"),
                                        list(ev["dns_answers"]),
                                        int(ev.get("dns_ttl", 300)), ts)
            if s:
                add("fast_flux", "high", note or "fast-flux DNS", "T1568",
                    ev.get("dns_qname"), s)

        # HTTP
        if ev.get("http_uri"):
            s, note = self.webshell.observe(src, ev.get("http_method", "GET"),
                                            ev["http_uri"], int(ev.get("http_status", 0)),
                                            int(ev.get("http_req_len", 0)),
                                            int(ev.get("http_resp_len", 0)))
            if s:
                add("webshell", "high" if s < 0.9 else "critical",
                    note or "webshell pattern", "T1505.003", ev["http_uri"], s)

        # Auth / lateral movement
        if ev.get("event_type") in ("logon", "auth") and ev.get("dst_host"):
            for s, note, mitre in self.latmov.observe(
                    ts, src, ev["dst_host"], ev.get("user", "?"),
                    str(ev.get("logon_type", "")),
                    ev.get("ntlm_hash"), ev.get("share")):
                add("lateral_movement", "high" if s < 0.9 else "critical",
                    note, mitre, f"{src}->{ev['dst_host']}", s)

        with self._lock:
            self.events_seen += 1
            self.findings.extend(out)

        max_risk = int(max((f["score"] for f in out), default=0.0) * 100)
        verdict = ("BLOCK" if max_risk >= 85 else "INVESTIGATE" if max_risk >= 60
                   else "MONITOR" if max_risk >= 35 else "LOG")
        return {"findings": out, "max_risk": max_risk, "verdict": verdict, "ts": ts}

    def stats(self) -> dict[str, Any]:
        by_engine: dict[str, int] = defaultdict(int)
        for f in self.findings:
            by_engine[f["engine"]] += 1
        return {"uptime_seconds": round(time.time() - self.started),
                "events_seen": self.events_seen,
                "findings_total": len(self.findings),
                "findings_by_engine": dict(by_engine)}
