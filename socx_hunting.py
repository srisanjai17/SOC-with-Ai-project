"""
SOC-X Threat Hunting & IOC Extraction v1.0
==========================================
  - HuntEngine: built-in, MITRE-mapped hunts over the event buffer
    (beaconing, rare parent/child processes, persistence, logon anomalies)
  - extract_iocs(): pull structured IOCs (IPs, hashes, URLs, domains,
    emails, CVEs, file paths) out of ANY text — emails, pastes, logs,
    SIEM exports — with de-duplication and private-IP filtering.

    from socx_hunting import HuntEngine, extract_iocs
"""

from __future__ import annotations

import math
import re
import threading
import time
from collections import defaultdict, deque
from typing import Any

__all__ = ["HuntEngine", "extract_iocs", "HUNT_LIBRARY"]


# ── IOC extraction ───────────────────────────────────────────────

_IPV4_RE = re.compile(r"\b((?:\d{1,3}\.){3}\d{1,3})\b")
_MD5_RE = re.compile(r"\b([a-fA-F0-9]{32})\b")
_SHA1_RE = re.compile(r"\b([a-fA-F0-9]{40})\b")
_SHA256_RE = re.compile(r"\b([a-fA-F0-9]{64})\b")
_URL_RE = re.compile(r"\bhttps?://[^\s'\"<>)]+", re.I)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
_DOMAIN_RE = re.compile(r"\b(?:[a-zA-Z0-9-]+\.)+(?:com|net|org|io|info|biz|ru|cn|tk|ml|ga|cf|top|xyz|pw|cc|su|online|site|link)\b")
_PATH_RE = re.compile(r"(?:[A-Za-z]:\\[^\s\"'<>|]+|/(?:usr|bin|etc|var|opt|home|tmp)/[^\s\"'<>|]+)")


def _is_public_ip(ip: str) -> bool:
    parts = ip.split(".")
    if len(parts) != 4 or not all(p.isdigit() and 0 <= int(p) <= 255 for p in parts):
        return False
    a, b = int(parts[0]), int(parts[1])
    if a in (0, 10, 127) or a >= 224:
        return False
    if a == 169 and b == 254:
        return False
    if a == 172 and 16 <= b <= 31:
        return False
    if a == 192 and b == 168:
        return False
    if a == 100 and 64 <= b <= 127:
        return False
    return True


def extract_iocs(text: str, source: str = "manual") -> dict[str, Any]:
    """Pull structured IOCs from arbitrary text."""
    ips = {m for m in _IPV4_RE.findall(text) if _is_public_ip(m)}
    sha256 = {m.lower() for m in _SHA256_RE.findall(text)}
    sha1 = {m.lower() for m in _SHA1_RE.findall(text)} - sha256
    md5 = {m.lower() for m in _MD5_RE.findall(text)} - sha1 - sha256
    urls = {m.rstrip(".,;)]}") for m in _URL_RE.findall(text)}
    emails = set(_EMAIL_RE.findall(text))
    cves = {m.upper() for m in _CVE_RE.findall(text)}
    domains = {m.lower() for m in _DOMAIN_RE.findall(text)}
    domains -= {u.split("/")[2].split(":")[0].lower() for u in urls if "//" in u}
    paths = set(_PATH_RE.findall(text))
    iocs = ([{"type": "ip", "value": v} for v in sorted(ips)]
            + [{"type": "sha256", "value": v} for v in sorted(sha256)]
            + [{"type": "sha1", "value": v} for v in sorted(sha1)]
            + [{"type": "md5", "value": v} for v in sorted(md5)]
            + [{"type": "url", "value": v} for v in sorted(urls)]
            + [{"type": "domain", "value": v} for v in sorted(domains)]
            + [{"type": "email", "value": v} for v in sorted(emails)]
            + [{"type": "cve", "value": v} for v in sorted(cves)]
            + [{"type": "path", "value": v} for v in sorted(paths)])
    for i in iocs:
        i["source"] = source
        i["extracted_ts"] = time.time()
    return {"iocs": iocs, "counts": {
        "ip": len(ips), "sha256": len(sha256), "sha1": len(sha1),
        "md5": len(md5), "url": len(urls), "domain": len(domains),
        "email": len(emails), "cve": len(cves), "path": len(paths),
        "total": len(iocs)}}


# ── Hunting ──────────────────────────────────────────────────────

HUNT_LIBRARY = [
    {"id": "HUNT-001", "name": "Beaconing (periodic connections)",
     "mitre": "T1071.001", "severity": "high",
     "description": "Connections with low jitter over a fixed interval"},
    {"id": "HUNT-002", "name": "Rare parent/child process",
     "mitre": "T1059", "severity": "medium",
     "description": "First-seen process ancestry pairs"},
    {"id": "HUNT-003", "name": "Persistence mechanisms",
     "mitre": "T1547", "severity": "high",
     "description": "Run keys, services, scheduled tasks, startup folders"},
    {"id": "HUNT-004", "name": "Unusual logon type for account",
     "mitre": "T1078", "severity": "medium",
     "description": "Account using a logon type never seen before"},
    {"id": "HUNT-005", "name": "Off-hours admin activity",
     "mitre": "T1036", "severity": "low",
     "description": "Privileged actions outside 08:00-18:00 local"},
    {"id": "HUNT-006", "name": "Encoded PowerShell cradle",
     "mitre": "T1059.001", "severity": "critical",
     "description": "Download-cradle + encoded command combos"},
]

_PERSIST_RE = re.compile(r"(run\\|runonce\\|currentversion\\run|"
                         r"scheduled.?task|cron\.d|systemd/system|rc\.local|"
                         r"startup|launchagents|launchdaemons)", re.I)
_CRADLE_RE = re.compile(r"(iex|invoke-expression).*(downloadstring|downloadfile|"
                        r"frombase64string)|-enc(odedcommand)?\s", re.I | re.S)


class HuntEngine:
    """Stateful hunts over a rolling event buffer."""

    def __init__(self, buffer_size: int = 50_000):
        self.buffer: deque = deque(maxlen=buffer_size)
        self._parent_child: dict[str, set] = defaultdict(set)
        self._logon_types: dict[str, set] = defaultdict(set)
        self._intervals: dict[tuple, deque] = defaultdict(lambda: deque(maxlen=100))
        self.hits: deque = deque(maxlen=5_000)
        self._lock = threading.Lock()

    # -- feed ----------------------------------------------------
    def add_event(self, ev: dict[str, Any]) -> None:
        ts = float(ev.get("ts") or time.time())
        user = ev.get("user", "unknown")
        proc = ev.get("process")
        parent = ev.get("parent_process")
        if proc and parent:
            self._parent_child[parent.lower()].add(proc.lower())
        if ev.get("event_type") in ("logon", "auth"):
            self._logon_types[user].add(str(ev.get("logon_type", "?")))
        if ev.get("dst_ip") and ev.get("dst_port"):
            self._intervals[(ev.get("src_ip", "?"), ev["dst_ip"], ev["dst_port"])].append(ts)
        with self._lock:
            self.buffer.append({**ev, "ts": ts})

    # -- hunts ----------------------------------------------------
    def _hunt_beaconing(self) -> list[dict[str, Any]]:
        hits = []
        for (s, d, p), q in self._intervals.items():
            if len(q) < 8:
                continue
            ts_sorted = sorted(q)
            iv = [b - a for a, b in zip(ts_sorted, ts_sorted[1:]) if b > a]
            if len(iv) < 7:
                continue
            mean = sum(iv) / len(iv)
            if mean <= 0:
                continue
            cv = math.sqrt(sum((i - mean) ** 2 for i in iv) / len(iv)) / mean
            if cv <= 0.10:
                hits.append({"hunt": "HUNT-001", "severity": "high",
                             "message": f"beacon {s} -> {d}:{p} every ~{int(mean)}s (CV={cv:.2f})",
                             "mitre": "T1071.001",
                             "indicator": f"{s}->{d}:{p}"})
        return hits

    def _hunt_rare_parent_child(self) -> list[dict[str, Any]]:
        hits, known = [], self._parent_child
        for ev in list(self.buffer)[-500:]:
            proc, parent = ev.get("process"), ev.get("parent_process")
            if not proc or not parent:
                continue
            p, c = parent.lower(), proc.lower()
            sibs = known.get(p, set())
            if c not in sibs and len(sibs) > 0:
                risky_parent = p in ("winword.exe", "excel.exe", "powershell.exe",
                                     "wscript.exe", "mshta.exe", "rundll32.exe")
                if risky_parent:
                    hits.append({"hunt": "HUNT-002",
                                 "severity": "critical" if risky_parent else "medium",
                                 "message": f"{parent} spawned {proc} (rare pair)",
                                 "mitre": "T1059", "indicator": f"{p} -> {c}"})
        return hits[:20]

    def _hunt_persistence(self) -> list[dict[str, Any]]:
        hits = []
        for ev in self.buffer:
            tgt = " ".join(str(ev.get(k, "")) for k in
                           ("registry_key", "command", "file_path", "uri", "message"))
            if _PERSIST_RE.search(tgt):
                hits.append({"hunt": "HUNT-003", "severity": "high",
                             "message": f"persistence artifact: {tgt[:100]}",
                             "mitre": "T1547",
                             "indicator": str(ev.get("host") or ev.get("src_ip"))})
                if len(hits) >= 25:
                    break
        return hits

    def _hunt_logon_type(self) -> list[dict[str, Any]]:
        hits = []
        for ev in self.buffer:
            if ev.get("event_type") not in ("logon", "auth"):
                continue
            user, lt = ev.get("user", "?"), str(ev.get("logon_type", "?"))
            seen = self._logon_types.get(user, set())
            if seen and lt not in seen and lt in ("10", "3", "NETWORK", "RDP"):
                hits.append({"hunt": "HUNT-004", "severity": "medium",
                             "message": f"{user} used new logon type {lt}",
                             "mitre": "T1078", "indicator": user})
                if len(hits) >= 15:
                    break
        return hits

    def _hunt_offhours(self) -> list[dict[str, Any]]:
        hits = []
        for ev in self.buffer:
            if ev.get("event_type") not in ("logon", "admin_action"):
                continue
            hour = time.localtime(ev["ts"]).tm_hour
            if not (8 <= hour <= 18):
                hits.append({"hunt": "HUNT-005", "severity": "low",
                             "message": f"{ev.get('user', '?')} privileged action at {hour:02d}:00",
                             "mitre": "T1036",
                             "indicator": str(ev.get("user"))})
                if len(hits) >= 20:
                    break
        return hits

    def _hunt_cradle(self) -> list[dict[str, Any]]:
        hits = []
        for ev in self.buffer:
            cmd = str(ev.get("command") or ev.get("payload") or "")
            if _CRADLE_RE.search(cmd):
                hits.append({"hunt": "HUNT-006", "severity": "critical",
                             "message": f"encoded/cradle command: {cmd[:100]}",
                             "mitre": "T1059.001",
                             "indicator": str(ev.get("host") or ev.get("src_ip"))})
                if len(hits) >= 15:
                    break
        return hits

    # -- public API ------------------------------------------------
    def run_all(self) -> dict[str, Any]:
        results = (self._hunt_beaconing() + self._hunt_rare_parent_child()
                   + self._hunt_persistence() + self._hunt_logon_type()
                   + self._hunt_offhours() + self._hunt_cradle())
        with self._lock:
            self.hits.extend(results)
        return {"hunts_available": HUNT_LIBRARY, "hits": results,
                "hits_total": len(results),
                "events_in_buffer": len(self.buffer)}

    def stats(self) -> dict[str, Any]:
        by_hunt: dict[str, int] = defaultdict(int)
        for h in self.hits:
            by_hunt[h["hunt"]] += 1
        return {"events_in_buffer": len(self.buffer), "hits_total": len(self.hits),
                "hits_by_hunt": dict(by_hunt), "library": HUNT_LIBRARY}
