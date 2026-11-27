"""
SOC-X Operational Toolkit v1.0
==============================
Active & forensic tools for the SOC:

  - PortScanner     async TCP scanner w/ banner grab + risk hints
  - SSLAnalyzer     certificate & TLS posture checks
  - LogParser       syslog / combined-HTTP / auth.log / JSON-NDJSON parsers
  - CaseManager     incident cases, evidence hash-chain, tasks, timeline,
                    JSON report export

Pure stdlib (asyncio). No new dependencies.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import re
import socket
import ssl
import threading
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

__all__ = ["PortScanner", "SSLAnalyzer", "LogParser", "CaseManager"]


# ── Async port scanner ───────────────────────────────────────────

_TOP_PORTS = [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445,
              993, 995, 1433, 1521, 1723, 2049, 2222, 2375, 3000, 3306,
              3389, 4000, 4040, 4369, 4443, 4444, 5000, 5432, 5555, 5601,
              5672, 5900, 5985, 5986, 6379, 7001, 8000, 8008, 8080, 8081,
              8443, 8888, 9000, 9042, 9090, 9091, 9200, 9300, 9418, 11211,
              27017, 27018, 50000]

_BANNER_PORTS = {21: "FTP", 22: "SSH", 25: "SMTP", 80: "HTTP", 110: "POP3",
                 143: "IMAP", 443: "HTTPS", 445: "SMB", 3306: "MySQL",
                 3389: "RDP", 5432: "Postgres", 6379: "Redis",
                 8080: "HTTP-ALT", 9200: "Elastic", 27017: "MongoDB"}

_RISK_HINTS = {
    23: "TELNET cleartext — consider disabling",
    21: "FTP cleartext — prefer SFTP",
    445: "SMB exposed — verify patching (WannaCry/NotPetya class)",
    3389: "RDP exposed to network — enforce NLA + lockout policy",
    6379: "Redis no-auth by default — bind to localhost",
    9200: "Elasticsearch often unauthenticated — check _cluster/health",
    27017: "MongoDB often unauthenticated — enable auth",
    2375: "Docker API unencrypted — NEVER expose",
    4444: "Metasploit default handler port",
    5555: "Android ADB — should never be exposed",
}


class PortScanner:
    """High-speed async connect-scan with banner grab."""

    def __init__(self, concurrency: int = 256, timeout: float = 1.5):
        self.concurrency = concurrency
        self.timeout = timeout

    async def _grab_banner(self, ip: str, port: int) -> str:
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(ip, port), timeout=self.timeout)
            try:
                if port in (80, 8080):
                    writer.write(b"GET / HTTP/1.0\r\nHost: x\r\n\r\n")
                elif port == 443:
                    writer.write(b"\x16\x03\x01\x00\x00")  # minimal TLS probe
                else:
                    writer.write(b"\r\n")
                await writer.drain()
                data = await asyncio.wait_for(reader.read(128), timeout=self.timeout)
                return data.decode("latin-1", "ignore").strip()[:100]
            finally:
                writer.close()
        except Exception:
            return ""

    async def _probe(self, ip: str, port: int, sem: asyncio.Semaphore,
                     results: list) -> None:
        async with sem:
            try:
                conn = asyncio.open_connection(ip, port)
                _, writer = await asyncio.wait_for(conn, timeout=self.timeout)
                writer.close()
                banner = await self._grab_banner(ip, port)
                results.append({"port": port, "service": _BANNER_PORTS.get(port, "?"),
                                "banner": banner,
                                "risk_hint": _RISK_HINTS.get(port)})
            except Exception:
                pass

    async def scan_async(self, ip: str, ports: list[int] | None = None) -> dict[str, Any]:
        t0 = time.time()
        ports = ports or _TOP_PORTS
        sem = asyncio.Semaphore(self.concurrency)
        results: list[dict[str, Any]] = []
        await asyncio.gather(*[self._probe(ip, p, sem, results) for p in ports])
        results.sort(key=lambda r: r["port"])
        return {"target": ip, "scanned": len(ports), "open": results,
                "open_count": len(results),
                "exposure_score": min(100, len(results) * 4 + sum(
                    10 for r in results if r["risk_hint"])),
                "elapsed_ms": round((time.time() - t0) * 1000, 1)}

    def scan(self, ip: str, ports: list[int] | None = None) -> dict[str, Any]:
        return asyncio.run(self.scan_async(ip, ports))


# ── SSL / TLS analyzer ───────────────────────────────────────────

class SSLAnalyzer:
    def analyze(self, host: str, port: int = 443, timeout: float = 5.0) -> dict[str, Any]:
        issues = []
        ctx = ssl.create_default_context()
        try:
            with socket.create_connection((host, port), timeout=timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    cert = ssock.getpeercert()
                    cipher = ssock.cipher()
                    days_left = None
                    if cert.get("notAfter"):
                        exp = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z")
                        exp = exp.replace(tzinfo=timezone.utc)
                        days_left = (exp - datetime.now(timezone.utc)).days
                        if days_left < 0:
                            issues.append("CERTIFICATE EXPIRED")
                        elif days_left < 30:
                            issues.append(f"certificate expires in {days_left} days")
                    if cipher and cipher[2] and int(cipher[2]) < 128:
                        issues.append(f"weak cipher {cipher[0]}")
                    san = [v for t, v in cert.get("subjectAltName", []) if t == "DNS"]
                    issuer = dict(x[0] for x in cert.get("issuer", ()))
                    if "Let's Encrypt" not in str(issuer) and not san:
                        issues.append("no SAN entries")
                    return {"host": host, "port": port, "tls_version": cipher[1] if cipher else "?",
                            "cipher": cipher[0] if cipher else "?",
                            "issuer": issuer.get("organizationName", str(issuer)),
                            "subject_alt_names": san[:10], "days_until_expiry": days_left,
                            "grade": "A" if not issues else "B" if len(issues) == 1 else "F",
                            "issues": issues}
        except ssl.SSLCertVerificationError as e:
            return {"host": host, "port": port, "grade": "F",
                    "issues": [f"certificate verification failed: {e.verify_message}"]}
        except Exception as e:
            return {"host": host, "port": port, "grade": "F",
                    "issues": [f"TLS handshake failed: {e}"]}


# ── Log parsers ──────────────────────────────────────────────────

_SYSLOG_RE = re.compile(r"^(\w{3}\s+\d+\s[\d:]+)\s(\S+)\s(\S+?)(?:\[(\d+)\])?:\s(.*)$")
_AUTH_FAIL_RE = re.compile(r"Failed password for (?:invalid user )?(\S+) from ((?:\d{1,3}\.){3}\d{1,3})")
_HTTP_RE = re.compile(r'"(\S+)\s(\S+)\sHTTP/[\d.]+"\s(\d{3})\s(\d+|-)')


class LogParser:
    """Parse common log formats into normalized events."""

    def parse_syslog(self, text: str) -> list[dict[str, Any]]:
        out = []
        for line in text.splitlines():
            m = _SYSLOG_RE.match(line)
            if m:
                out.append({"ts_raw": m.group(1), "host": m.group(2),
                            "process": m.group(3), "pid": m.group(4),
                            "message": m.group(5)})
        return out

    def parse_auth_log(self, text: str) -> dict[str, Any]:
        failures: dict[str, dict[str, Any]] = {}
        for line in text.splitlines():
            m = _AUTH_FAIL_RE.search(line)
            if m:
                user, ip = m.group(1), m.group(2)
                slot = failures.setdefault(ip, {"ip": ip, "users": set(), "attempts": 0})
                slot["users"].add(user)
                slot["attempts"] += 1
        flagged = [{"ip": v["ip"], "attempts": v["attempts"],
                    "users_targeted": sorted(v["users"]),
                    "verdict": "BRUTE_FORCE" if v["attempts"] >= 10 else
                               "PASSWORD_SPRAY" if len(v["users"]) >= 5 else "LOW"}
                   for v in failures.values()]
        return {"events_parsed": len(text.splitlines()), "failure_sources": flagged}

    def parse_http_access(self, text: str) -> dict[str, Any]:
        status: dict[str, int] = {}
        ips: dict[str, int] = {}
        suspicious = []
        for line in text.splitlines():
            m = _HTTP_RE.search(line)
            if not m:
                continue
            method, uri, code, size = m.group(1), m.group(2), m.group(3), m.group(4)
            status[code] = status.get(code, 0) + 1
            ip_m = re.match(r"((?:\d{1,3}\.){3}\d{1,3})", line)
            if ip_m:
                ips[ip_m.group(1)] = ips.get(ip_m.group(1), 0) + 1
            if code == "200" and re.search(r"(\.\./|union\+select|cmd=|\${jndi)", uri, re.I):
                suspicious.append({"ip": ip_m.group(1) if ip_m else "?",
                                   "uri": uri[:120], "code": code})
        top_ips = sorted(ips.items(), key=lambda kv: kv[1], reverse=True)[:10]
        return {"status_distribution": status,
                "top_source_ips": [{"ip": k, "requests": v} for k, v in top_ips],
                "suspicious_requests": suspicious[:25]}

    def parse_ndjson(self, text: str) -> list[dict[str, Any]]:
        out = []
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                continue
        return out


# ── Case management ──────────────────────────────────────────────

@dataclass
class Evidence:
    item: str
    sha256: str
    collected_by: str
    ts: float = field(default_factory=time.time)


@dataclass
class CaseTask:
    title: str
    assignee: str = "unassigned"
    status: str = "open"
    due_ts: float | None = None


class Case:
    def __init__(self, title: str, severity: str, owner: str, tags: list[str]):
        self.id = f"CASE-{uuid.uuid4().hex[:8].upper()}"
        self.title = title
        self.severity = severity if severity in ("low", "medium", "high", "critical") else "medium"
        self.owner = owner
        self.tags = tags
        self.status = "open"
        self.created_ts = time.time()
        self.closed_ts: float | None = None
        self.evidence: list[Evidence] = []
        self.tasks: list[CaseTask] = []
        self.timeline: list[dict[str, Any]] = []

    def log(self, event: str, actor: str, detail: str = "") -> None:
        self.timeline.append({"ts": time.time(), "actor": actor,
                              "event": event, "detail": detail})

    def add_evidence(self, item: str, actor: str) -> Evidence:
        ev = Evidence(item=item, sha256=hashlib.sha256(
            item.encode()).hexdigest(), collected_by=actor)
        self.evidence.append(ev)
        self.log("evidence_added", actor, f"sha256={ev.sha256[:16]}...")
        return ev

    def add_task(self, title: str, assignee: str = "unassigned") -> None:
        self.tasks.append(CaseTask(title=title, assignee=assignee))
        self.log("task_added", self.owner, title)

    def verify_chain(self) -> dict[str, Any]:
        recomputed = [hashlib.sha256(e.item.encode()).hexdigest() == e.sha256
                      for e in self.evidence]
        return {"ok": all(recomputed), "items": len(self.evidence),
                "tampered": [i for i, ok in enumerate(recomputed) if not ok]}


class CaseManager:
    def __init__(self):
        self.cases: dict[str, Case] = {}
        self._lock = threading.Lock()

    def open_case(self, title: str, severity: str, owner: str,
                  tags: list[str] | None = None) -> dict[str, Any]:
        c = Case(title, severity, owner, tags or [])
        c.log("case_opened", owner, title)
        with self._lock:
            self.cases[c.id] = c
        return {"case_id": c.id, "title": c.title, "severity": c.severity,
                "status": c.status, "owner": c.owner}

    def get(self, case_id: str) -> dict[str, Any] | None:
        c = self.cases.get(case_id)
        if not c:
            return None
        return {"case_id": c.id, "title": c.title, "severity": c.severity,
                "status": c.status, "owner": c.owner, "tags": c.tags,
                "created_ts": c.created_ts, "closed_ts": c.closed_ts,
                "evidence": [{"item": e.item, "sha256": e.sha256,
                              "collected_by": e.collected_by} for e in c.evidence],
                "evidence_chain_ok": c.verify_chain()["ok"],
                "tasks": [{"title": t.title, "assignee": t.assignee, "status": t.status}
                          for t in c.tasks],
                "timeline": c.timeline}

    def add_evidence(self, case_id: str, item: str, actor: str) -> dict[str, Any]:
        c = self.cases.get(case_id)
        if not c:
            return {"error": "case not found"}
        ev = c.add_evidence(item, actor)
        return {"case_id": case_id, "sha256": ev.sha256}

    def add_task(self, case_id: str, title: str, assignee: str) -> dict[str, Any]:
        c = self.cases.get(case_id)
        if not c:
            return {"error": "case not found"}
        c.add_task(title, assignee)
        return {"case_id": case_id, "task": title, "assignee": assignee}

    def close(self, case_id: str, actor: str, resolution: str) -> dict[str, Any]:
        c = self.cases.get(case_id)
        if not c:
            return {"error": "case not found"}
        c.status = "closed"
        c.closed_ts = time.time()
        c.log("case_closed", actor, resolution)
        return {"case_id": case_id, "status": "closed", "resolution": resolution}

    def list(self, status: str | None = None) -> dict[str, Any]:
        out = []
        for c in self.cases.values():
            if status and c.status != status:
                continue
            out.append({"case_id": c.id, "title": c.title, "severity": c.severity,
                        "status": c.status, "owner": c.owner,
                        "open_tasks": sum(1 for t in c.tasks if t.status == "open"),
                        "evidence_count": len(c.evidence)})
        sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        out.sort(key=lambda x: (sev_rank.get(x["severity"], 9), x["case_id"]))
        return {"cases": out, "total": len(out)}

    def export_report(self, case_id: str) -> dict[str, Any]:
        c = self.get(case_id)
        if not c:
            return {"error": "case not found"}
        c["report_generated_ts"] = time.time()
        return c
