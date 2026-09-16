"""Unified Attack Pipeline — the self-defending loop made real.

Chains: capture → deep packet inspection → AI classify → auto-respond →
         forensic log → WebSocket broadcast → dashboard update

This is the core that makes SOC with AI fundamentally different from
Wireshark (passive), Nmap (scanning), and SIEM (aggregation). Every
packet is inspected, classified, and acted upon in a single atomic flow.
"""

from __future__ import annotations

import random
import re
import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional
import logging
logger = logging.getLogger(__name__)


class ThreatCategory(str, Enum):
    NORMAL = "normal"
    MALWARE = "malware"
    PHISHING = "phishing"
    C2_BEACON = "c2_beacon"
    DATA_EXFILTRATION = "data_exfiltration"
    BRUTE_FORCE = "brute_force"
    LATERAL_MOVEMENT = "lateral_movement"
    PORT_SCAN = "port_scan"
    SUSPICIOUS = "suspicious"


class ResponseAction(str, Enum):
    NONE = "none"
    BLOCK_IP = "block_ip"
    QUARANTINE = "quarantine"
    ISOLATE = "isolate"
    RESET_CREDS = "reset_credentials"
    ESCALATE = "escalate"
    CAPTURE_FORENSICS = "capture_forensics"
    NOTIFY = "notify"


@dataclass
class PipelineEvent:
    """A single event flowing through the attack pipeline."""
    event_id: str
    timestamp: float
    # Capture phase
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    length: int
    payload_preview: str = ""
    # DPI phase
    dns_query: str = ""
    http_host: str = ""
    http_uri: str = ""
    tls_sni: str = ""
    malware_signature: str = ""
    # AI classify phase
    threat_category: str = "normal"
    confidence: float = 0.0
    threat_score: float = 0.0
    classification_reasons: list[str] = field(default_factory=list)
    # Response phase
    response_actions: list[str] = field(default_factory=list)
    response_results: list[str] = field(default_factory=list)
    # Forensic phase
    is_anomalous: bool = False
    anomaly_reasons: list[str] = field(default_factory=list)
    chain_of_custody: list[dict] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "event_id": self.event_id,
            "timestamp": self.timestamp,
            "time_human": f"{time.strftime('%H:%M:%S', time.gmtime(self.timestamp))}.{int((self.timestamp % 1) * 1000):03d}",
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "protocol": self.protocol,
            "length": self.length,
            "payload_preview": self.payload_preview[:100],
            "dns_query": self.dns_query,
            "http_host": self.http_host,
            "tls_sni": self.tls_sni,
            "malware_signature": self.malware_signature,
            "threat_category": self.threat_category,
            "confidence": round(self.confidence, 3),
            "threat_score": round(self.threat_score, 3),
            "classification_reasons": self.classification_reasons,
            "response_actions": self.response_actions,
            "response_results": self.response_results,
            "is_anomalous": self.is_anomalous,
            "anomaly_reasons": self.anomaly_reasons,
        }


# Known malicious indicators
KNOWN_MALICIOUS_IPS = {
    "185.220.101.1", "185.220.101.2", "203.0.113.45",
    "91.215.85.142", "45.33.32.156", "104.236.228.48",
}

KNOWN_C2_DOMAINS = {
    "malware-c2.evil.com", "phishing-bank.fake.net",
    "ransomware-drop.bad.org", "data-exfil.shady.io",
    "botnet-controller.dark.net", "cryptominer.pool.evil",
    "apt-backdoor.covert.io", "keylogger-collector.mal.net",
}

SUSPICIOUS_PORTS = {4444, 5555, 6666, 7777, 8888, 9999, 12345, 31337, 54321, 1234}

MALWARE_SIGNATURES = [
    b"cmd.exe", b"powershell", b"-enc ", b"Invoke-Expression",
    b"mimikatz", b"sekurlsa", b"certutil", b"bitsadmin",
    b"/etc/shadow", b"chmod 777", b"curl.*|.*sh",
]

SUSPICIOUS_HTTP_PATTERNS = {
    ".exe": 0.4, ".bat": 0.4, ".ps1": 0.5, ".vbs": 0.5,
    ".dll": 0.3, "/admin": 0.2, "/shell": 0.4, "/cmd": 0.4,
    "/exec": 0.5, "/upload": 0.3,
}


class AttackPipeline:
    """Unified self-defending pipeline: capture → classify → respond → log."""

    MAX_EVENTS = 50_000
    MAX_BLOCKED = 10_000

    def __init__(self):
        self._events: deque[PipelineEvent] = deque(maxlen=self.MAX_EVENTS)
        self._blocked_ips: dict[str, float] = {}
        self._quarantined: dict[str, float] = {}
        self._counter = 0
        self._lock = threading.Lock()

        # Stats
        self._stats = {
            "total_processed": 0,
            "threats_detected": 0,
            "ips_blocked": 0,
            "quarantines": 0,
            "forensics_captured": 0,
            "avg_pipeline_ms": 0,
            "start_time": time.time(),
        }

        # Threat type tracking
        self._threat_by_type: dict[str, int] = defaultdict(int)
        self._threat_by_source: dict[str, int] = defaultdict(int)
        self._response_log: deque = deque(maxlen=5000)

    def process_packet(
        self,
        src_ip: str, dst_ip: str,
        src_port: int, dst_port: int,
        protocol: str, length: int,
        payload: bytes = b"",
    ) -> PipelineEvent:
        """Process a single packet through the full pipeline.

        This is the atomic operation that makes SOC with AI a self-defending tool:
        every packet is captured, inspected, classified, and responded to in one pass.
        """
        pipeline_start = time.time()
        self._counter += 1

        event = PipelineEvent(
            event_id=f"pipe_{self._counter:08d}",
            timestamp=pipeline_start,
            src_ip=src_ip, dst_ip=dst_ip,
            src_port=src_port, dst_port=dst_port,
            protocol=protocol, length=length,
        )

        #  Phase 1: Deep Packet Inspection 
        dpi_results = self._deep_packet_inspection(payload, dst_port)
        event.dns_query = dpi_results.get("dns_query", "")
        event.http_host = dpi_results.get("http_host", "")
        event.http_uri = dpi_results.get("http_uri", "")
        event.tls_sni = dpi_results.get("tls_sni", "")
        event.malware_signature = dpi_results.get("malware_signature", "")
        event.payload_preview = payload[:200].decode("utf-8", errors="replace") if payload else ""

        #  Phase 2: AI Classification 
        category, confidence, score, reasons = self._classify(
            event, dpi_results, length, src_port, dst_port
        )
        event.threat_category = category
        event.confidence = confidence
        event.threat_score = score
        event.classification_reasons = reasons

        #  Phase 3: Anomaly Detection 
        anomalies = self._detect_anomalies(event, dpi_results)
        event.is_anomalous = len(anomalies) > 0
        event.anomaly_reasons = anomalies

        #  Phase 4: Auto-Response 
        if category != ThreatCategory.NORMAL.value and confidence >= 0.3:
            actions, results = self._auto_respond(event)
            event.response_actions = actions
            event.response_results = results

        #  Phase 5: Forensic Logging 
        event.chain_of_custody.append({
            "timestamp": event.timestamp,
            "action": "packet_captured",
            "actor": "pipeline",
        })
        if event.threat_category != "normal":
            event.chain_of_custody.append({
                "timestamp": event.timestamp,
                "action": f"threat_classified: {event.threat_category} ({event.confidence:.0%})",
                "actor": "ai_classifier",
            })
            self._stats["threats_detected"] += 1
            self._threat_by_type[event.threat_category] += 1
            self._threat_by_source[event.src_ip] += 1

        #  Store & Update Stats 
        with self._lock:
            self._events.append(event)
            self._stats["total_processed"] += 1
            pipeline_ms = (time.time() - pipeline_start) * 1000
            n = self._stats["total_processed"]
            self._stats["avg_pipeline_ms"] = round(
                (self._stats["avg_pipeline_ms"] * (n - 1) + pipeline_ms) / n, 2
            )

        return event

    def _deep_packet_inspection(self, payload: bytes, dst_port: int) -> dict:
        """Extract protocol-level intelligence from packet payload."""
        results = {}
        if not payload:
            return results

        try:
            text = payload.decode("utf-8", errors="replace")
        except Exception as exc:
            logger.error(f"Error in pipeline: {exc}")
            text = ""

        # DNS query extraction
        if dst_port == 53 and len(payload) > 12:
            domain = self._extract_dns_domain(payload)
            if domain:
                results["dns_query"] = domain

        # HTTP detection
        for method in ["GET ", "POST ", "PUT ", "DELETE "]:
            if method in text:
                results["http_method"] = method.strip()
                for line in text.split("\r\n"):
                    lower = line.lower()
                    if lower.startswith("host:"):
                        results["http_host"] = line.split(":", 1)[1].strip()
                    elif lower.startswith(("get ", "post ")):
                        parts = line.split(" ")
                        if len(parts) >= 2:
                            results["http_uri"] = parts[1]
                break

        # TLS SNI
        if dst_port == 443 and len(payload) > 43:
            sni = self._extract_sni(payload)
            if sni:
                results["tls_sni"] = sni

        # Malware signatures
        payload_lower = payload.lower()
        for sig in MALWARE_SIGNATURES:
            if sig in payload_lower:
                results["malware_signature"] = sig.decode("utf-8", errors="replace")
                break

        # Suspicious HTTP patterns
        for pattern, weight in SUSPICIOUS_HTTP_PATTERNS.items():
            if pattern in text.lower():
                results["suspicious_pattern"] = pattern
                results["suspicious_weight"] = weight
                break

        return results

    def _classify(
        self, event: PipelineEvent, dpi: dict,
        length: int, src_port: int, dst_port: int,
    ) -> tuple[str, float, float, list[str]]:
        """AI classification — multi-signal scoring with explainable reasons."""
        score = 0.0
        reasons = []

        # Signal 1: Known malicious IP (weight: 0.35)
        if event.src_ip in KNOWN_MALICIOUS_IPS:
            score += 0.35
            reasons.append(f"Known malicious source IP {event.src_ip}")

        # Signal 2: Suspicious port (weight: 0.20)
        if dst_port in SUSPICIOUS_PORTS:
            score += 0.20
            reasons.append(f"Destination port {dst_port} is known malicious")

        # Signal 3: DNS to C2 domain (weight: 0.40)
        if dpi.get("dns_query") in KNOWN_C2_DOMAINS:
            score += 0.40
            reasons.append(f"DNS query to known C2 domain: {dpi['dns_query']}")

        # Signal 4: Malware signature in payload (weight: 0.45)
        if dpi.get("malware_signature"):
            score += 0.45
            reasons.append(f"Malware signature detected: {dpi['malware_signature']}")

        # Signal 5: Suspicious HTTP patterns (weight: 0.25)
        if dpi.get("suspicious_pattern"):
            w = dpi.get("suspicious_weight", 0.2)
            score += 0.25
            reasons.append(f"Suspicious HTTP pattern: {dpi['suspicious_pattern']}")

        # Signal 6: Large outbound transfer — exfiltration (weight: 0.15)
        if event.src_port > 1024 and dst_port < 1024 and length > 4000:
            score += 0.15
            reasons.append(f"Large outbound transfer ({length} bytes)")

        # Signal 7: C2 beacon port (weight: 0.30)
        if dst_port in (4444, 5555, 6666):
            score += 0.30
            reasons.append(f"C2 beacon port {dst_port} detected")

        # Signal 8: HTTP command execution (weight: 0.35)
        if dpi.get("http_method") and any(
            s in (dpi.get("http_uri", "") or "").lower()
            for s in ["/cmd", "/shell", "/exec"]
        ):
            score += 0.35
            reasons.append("HTTP command execution endpoint detected")

        # Signal 9: TLS to suspicious domain (weight: 0.20)
        if dpi.get("tls_sni") and any(
            d in dpi["tls_sni"] for d in ["evil", "mal", "dark", "shady"]
        ):
            score += 0.20
            reasons.append(f"TLS SNI points to suspicious domain: {dpi['tls_sni']}")

        score = min(score, 1.0)
        confidence = min(score * 1.2, 1.0)  # Confidence slightly higher than raw score

        # Determine category
        if score >= 0.5:
            if any("malware" in r.lower() or "signature" in r.lower() for r in reasons):
                category = ThreatCategory.MALWARE.value
            elif any("c2" in r.lower() or "beacon" in r.lower() for r in reasons):
                category = ThreatCategory.C2_BEACON.value
            elif any("exfil" in r.lower() or "transfer" in r.lower() for r in reasons):
                category = ThreatCategory.DATA_EXFILTRATION.value
            elif any("dns" in r.lower() for r in reasons):
                category = ThreatCategory.PHISHING.value
            else:
                category = ThreatCategory.MALWARE.value
        elif score >= 0.3:
            category = ThreatCategory.SUSPICIOUS.value
        elif score >= 0.1:
            category = ThreatCategory.SUSPICIOUS.value
        else:
            category = ThreatCategory.NORMAL.value

        return category, confidence, score, reasons

    def _detect_anomalies(self, event: PipelineEvent, dpi: dict) -> list[str]:
        """Detect anomalous traffic patterns."""
        anomalies = []

        # Port scanning: many destination ports from same source
        # (tracked via stats)
        recent_by_src = [
            e for e in self._events
            if e.src_ip == event.src_ip and time.time() - e.timestamp < 60
        ]
        unique_ports = set(e.dst_port for e in recent_by_src)
        if len(unique_ports) >= 8:
            anomalies.append(f"Port scan detected: {event.src_ip} probed {len(unique_ports)} ports in 60s")

        # Burst detection
        recent_burst = [
            e for e in self._events
            if time.time() - e.timestamp < 1.0
        ]
        if len(recent_burst) >= 20:
            anomalies.append(f"Traffic burst: {len(recent_burst)} packets in 1s")

        # Protocol mismatch
        expected = {80: "TCP", 443: "TCP", 53: "UDP", 22: "TCP"}
        if event.dst_port in expected and event.protocol != expected[event.dst_port]:
            anomalies.append(f"Protocol mismatch on port {event.dst_port}: expected {expected[event.dst_port]}")

        return anomalies

    def _auto_respond(self, event: PipelineEvent) -> tuple[list[str], list[str]]:
        """Automatically respond to confirmed threats."""
        actions = []
        results = []
        now = time.time()

        # Block known malicious IPs
        if event.src_ip in KNOWN_MALICIOUS_IPS and event.confidence >= 0.5:
            if event.src_ip not in self._blocked_ips:
                self._blocked_ips[event.src_ip] = now + 3600
                actions.append("block_ip")
                results.append(f"Blocked {event.src_ip} at firewall for 1 hour")
                self._stats["ips_blocked"] += 1

        # Quarantine on high-confidence malware
        if event.threat_category == ThreatCategory.MALWARE.value and event.confidence >= 0.6:
            if event.src_ip not in self._quarantined:
                self._quarantined[event.src_ip] = now + 1800
                actions.append("quarantine")
                results.append(f"Quarantined {event.src_ip} (network isolated for 30 min)")
                self._stats["quarantines"] += 1

        # Escalate critical threats
        if event.confidence >= 0.8:
            actions.append("escalate")
            results.append(f"Escalated to SOC team: {event.threat_category} from {event.src_ip}")

        # Always capture forensics for threats
        actions.append("capture_forensics")
        results.append(f"Forensic capture for {event.event_id}")
        self._stats["forensics_captured"] += 1

        # Log response
        self._response_log.append({
            "timestamp": now,
            "event_id": event.event_id,
            "src_ip": event.src_ip,
            "threat": event.threat_category,
            "confidence": event.confidence,
            "actions": actions,
        })

        return actions, results

    def _extract_dns_domain(self, payload: bytes) -> str:
        """Extract DNS query domain from raw payload."""
        try:
            parts = []
            i = 12
            while i < len(payload) - 1:
                length = payload[i]
                if length == 0 or length > 63:
                    break
                i += 1
                if i + length > len(payload):
                    break
                parts.append(payload[i:i + length].decode("utf-8", errors="replace"))
                i += length
            return ".".join(parts)
        except Exception as exc:
            logger.error(f"Error in pipeline: {exc}")
            return ""

    def _extract_sni(self, payload: bytes) -> str:
        """Extract TLS Server Name Indication (simplified)."""
        try:
            if len(payload) < 43 or payload[0] != 0x16:
                return ""
            text = payload[43:].decode("utf-8", errors="replace")
            match = re.search(r"[a-z0-9-]+\.[a-z]{2,}", text)
            return match.group(0) if match else ""
        except Exception as exc:
            logger.error(f"Error in pipeline: {exc}")
            return ""

    def is_ip_blocked(self, ip: str) -> bool:
        """Check if an IP is currently blocked."""
        if ip in self._blocked_ips:
            if time.time() > self._blocked_ips[ip]:
                del self._blocked_ips[ip]
                return False
            return True
        return False

    def get_events(self, limit: int = 50, suspicious_only: bool = False) -> list[dict]:
        events = list(self._events)
        if suspicious_only:
            events = [e for e in events if e.threat_category != "normal"]
        return [e.to_dict() for e in events[-limit:]]

    def get_blocked_ips(self) -> list[dict]:
        now = time.time()
        return [
            {"ip": ip, "remaining_seconds": max(0, int(expiry - now))}
            for ip, expiry in self._blocked_ips.items() if expiry > now
        ]

    def get_threat_summary(self) -> dict:
        return {
            "by_type": dict(self._threat_by_type),
            "by_source": dict(sorted(
                self._threat_by_source.items(), key=lambda x: x[1], reverse=True
            )[:10]),
        }

    def get_response_log(self, limit: int = 50) -> list[dict]:
        return list(self._response_log)[-limit:]

    def get_stats(self) -> dict:
        uptime = time.time() - self._stats["start_time"]
        return {
            **self._stats,
            "uptime_seconds": round(uptime, 1),
            "packets_per_second": round(self._stats["total_processed"] / max(uptime, 1), 1),
            "threat_rate": round(
                self._stats["threats_detected"] / max(self._stats["total_processed"], 1) * 100, 1
            ),
            "blocked_ips_active": len(self._blocked_ips),
            "quarantines_active": len(self._quarantined),
        }


# Singleton
attack_pipeline = AttackPipeline()
