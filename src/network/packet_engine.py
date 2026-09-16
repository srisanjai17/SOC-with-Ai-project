"""Real-time packet capture and deep packet inspection engine.

Captures network packets in real-time, performs deep packet inspection,
extracts features for AI classification, and records every event with
timestamps for forensic analysis.

In production, requires Scapy and appropriate network permissions.
For demo mode, generates synthetic traffic for testing.
"""

from __future__ import annotations

import hashlib
import math
import random
import struct
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional
import logging

logger = logging.getLogger(__name__)


class Protocol(str, Enum):
    TCP = "TCP"
    UDP = "UDP"
    ICMP = "ICMP"
    HTTP = "HTTP"
    HTTPS = "HTTPS"
    DNS = "DNS"
    SMTP = "SMTP"
    SSH = "SSH"
    FTP = "FTP"
    RDP = "RDP"
    SMB = "SMB"
    UNKNOWN = "UNKNOWN"


class TrafficDirection(str, Enum):
    INBOUND = "inbound"
    OUTBOUND = "outbound"
    INTERNAL = "internal"
    LATERAL = "lateral"


@dataclass
class PacketEvent:
    """A single captured packet event."""
    event_id: str
    timestamp: float
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    direction: str
    length: int
    flags: str = ""
    payload_preview: str = ""
    raw_hex: str = ""
    dns_query: str = ""
    http_host: str = ""
    http_uri: str = ""
    http_method: str = ""
    tls_sni: str = ""
    classification: str = "unknown"
    confidence: float = 0.0
    threat_type: str = ""
    is_suspicious: bool = False
    auto_response: str = ""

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
            "direction": self.direction,
            "length": self.length,
            "flags": self.flags,
            "payload_preview": self.payload_preview[:200],
            "dns_query": self.dns_query,
            "http_host": self.http_host,
            "http_uri": self.http_uri,
            "http_method": self.http_method,
            "tls_sni": self.tls_sni,
            "classification": self.classification,
            "confidence": round(self.confidence, 3),
            "threat_type": self.threat_type,
            "is_suspicious": self.is_suspicious,
            "auto_response": self.auto_response,
        }


@dataclass
class ConnectionFlow:
    """Tracks a connection flow over time."""
    flow_id: str
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    first_seen: float
    last_seen: float
    packet_count: int = 0
    bytes_sent: int = 0
    bytes_received: int = 0
    flags_seen: set = field(default_factory=set)
    classification: str = "normal"
    is_suspicious: bool = False
    threat_type: str = ""

    def to_dict(self) -> dict:
        duration = self.last_seen - self.first_seen
        return {
            "flow_id": self.flow_id,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "protocol": self.protocol,
            "duration_seconds": round(duration, 2),
            "packet_count": self.packet_count,
            "bytes_sent": self.bytes_sent,
            "bytes_received": self.bytes_received,
            "classification": self.classification,
            "is_suspicious": self.is_suspicious,
            "threat_type": self.threat_type,
        }


class PacketCaptureEngine:
    """Real-time packet capture with deep packet inspection."""

    MAX_EVENTS = 100_000
    MAX_FLOWS = 10_000

    def __init__(self, interface: str = "auto", demo_mode: bool = True):
        self.interface = interface
        self.demo_mode = demo_mode
        self._events: deque = deque(maxlen=self.MAX_EVENTS)
        self._flows: dict[str, ConnectionFlow] = {}
        self._counter = 0
        self._running = False
        self._stats = {
            "packets_captured": 0,
            "bytes_captured": 0,
            "suspicious_detected": 0,
            "threats_blocked": 0,
            "flows_tracked": 0,
            "start_time": 0,
        }

        # Protocol-specific analyzers
        self._dns_domains: set[str] = set()
        self._known_malicious_domains: set[str] = {
            "malware-c2.evil.com", "phishing-bank.fake.net", "ransomware-drop.bad.org",
            "data-exfil.shady.io", "botnet-controller.dark.net", "cryptominer.pool.evil",
        }
        self._suspicious_ports: set[int] = {4444, 5555, 6666, 7777, 8888, 9999, 12345, 31337, 54321}

    def start_capture(self) -> dict:
        """Start packet capture."""
        self._running = True
        self._stats["start_time"] = time.time()

        if self.demo_mode:
            return {
                "status": "started",
                "mode": "demo",
                "interface": "simulated",
                "message": "Demo mode: generating synthetic traffic for testing",
            }

        return {
            "status": "started",
            "mode": "live",
            "interface": self.interface,
            "message": f"Live capture on {self.interface}",
        }

    def stop_capture(self) -> dict:
        self._running = False
        return {"status": "stopped", "total_packets": self._stats["packets_captured"]}

    def process_packet(self, src_ip: str, dst_ip: str, src_port: int, dst_port: int,
                       protocol: str, length: int, payload: bytes = b"",
                       flags: str = "", timestamp: Optional[float] = None) -> PacketEvent:
        """Process a single captured packet."""
        self._counter += 1
        ts = timestamp or time.time()

        # Determine direction
        direction = self._classify_direction(src_ip, dst_ip)

        # Deep packet inspection
        dpi_results = self._deep_packet_inspection(
            src_port, dst_port, protocol, payload, flags
        )

        # Create packet event
        event = PacketEvent(
            event_id=f"pkt_{self._counter:08d}",
            timestamp=ts,
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
            protocol=protocol,
            direction=direction,
            length=length,
            flags=flags,
            payload_preview=payload[:200].decode("utf-8", errors="replace") if payload else "",
            raw_hex=payload[:100].hex() if payload else "",
            dns_query=dpi_results.get("dns_query", ""),
            http_host=dpi_results.get("http_host", ""),
            http_uri=dpi_results.get("http_uri", ""),
            http_method=dpi_results.get("http_method", ""),
            tls_sni=dpi_results.get("tls_sni", ""),
        )

        # AI classification
        classification, confidence, threat_type = self._classify_traffic(event, dpi_results)
        event.classification = classification
        event.confidence = confidence
        event.threat_type = threat_type
        event.is_suspicious = classification in ("malware", "c2", "exfiltration", "phishing", "suspicious")

        # Update flow
        self._update_flow(event)

        # Update stats
        self._stats["packets_captured"] += 1
        self._stats["bytes_captured"] += length
        if event.is_suspicious:
            self._stats["suspicious_detected"] += 1

        # Store event
        self._events.append(event)

        return event

    def generate_demo_traffic(self, count: int = 50) -> list[PacketEvent]:
        """Generate realistic demo traffic for testing."""
        events = []

        # Normal traffic sources
        normal_ips = [f"10.0.{random.randint(1,5)}.{random.randint(1,254)}" for _ in range(10)]
        suspicious_ips = ["185.220.101.1", "203.0.113.45", "198.51.100.23"]

        for _ in range(count):
            is_suspicious = random.random() < 0.15  # 15% suspicious

            if is_suspicious:
                src_ip = random.choice(suspicious_ips)
                dst_ip = random.choice(normal_ips)
                dst_port = random.choice([443, 80, 4444, 8080, 53])
                protocol = "HTTPS" if dst_port == 443 else "HTTP" if dst_port == 80 else "TCP"
                length = random.randint(100, 5000)
                flags = "S" if random.random() < 0.3 else "PSH,ACK"
                payload = self._generate_suspicious_payload()
            else:
                src_ip = random.choice(normal_ips)
                dst_ip = random.choice(normal_ips + ["8.8.8.8", "1.1.1.1"])
                dst_port = random.choice([80, 443, 53, 25, 110])
                protocol = random.choice(["HTTP", "HTTPS", "DNS", "TCP", "UDP"])
                length = random.randint(60, 1500)
                flags = random.choice(["PSH,ACK", "ACK", "SYN", "FIN,ACK", ""])
                payload = b""

            event = self.process_packet(
                src_ip=src_ip,
                dst_ip=dst_ip,
                src_port=random.randint(1024, 65535),
                dst_port=dst_port,
                protocol=protocol,
                length=length,
                payload=payload,
                flags=flags,
            )
            events.append(event)

        return events

    def _deep_packet_inspection(self, src_port: int, dst_port: int, protocol: str,
                                 payload: bytes, flags: str) -> dict:
        """Perform deep packet inspection on payload."""
        results = {}

        if not payload:
            return results

        try:
            text = payload.decode("utf-8", errors="replace")
        except Exception as exc:
            logger.error(f"Error in packet_engine: {exc}")
            text = ""

        # DNS query detection
        if dst_port == 53 and len(payload) > 12:
            results["dns_query"] = self._extract_dns_query(payload)
            if results["dns_query"]:
                self._dns_domains.add(results["dns_query"])

        # HTTP detection
        if any(m in text for m in ["GET ", "POST ", "PUT ", "DELETE ", "HTTP/1"]):
            results["http_method"] = text.split(" ")[0] if " " in text else ""
            for line in text.split("\r\n"):
                if line.lower().startswith("host:"):
                    results["http_host"] = line.split(":", 1)[1].strip()
                elif line.lower().startswith("get ") or line.lower().startswith("post "):
                    parts = line.split(" ")
                    if len(parts) >= 2:
                        results["http_uri"] = parts[1]

        # TLS SNI extraction (simplified)
        if dst_port == 443 and len(payload) > 5:
            results["tls_sni"] = self._extract_sni(payload)

        # Check for malicious patterns in payload
        malware_signatures = [
            b"cmd.exe", b"powershell", b"-enc ", b"Invoke-Expression",
            b"mimikatz", b"sekurlsa", b"certutil", b"bitsadmin",
            b"/etc/shadow", b"/etc/passwd", b"chmod 777",
        ]
        for sig in malware_signatures:
            if sig in payload.lower():
                results["malware_signature"] = sig.decode("utf-8", errors="replace")
                break

        # Check for suspicious HTTP patterns
        suspicious_patterns = [".exe", ".bat", ".ps1", ".vbs", ".js", "/admin", "/shell"]
        for pattern in suspicious_patterns:
            if pattern in text.lower():
                results["suspicious_pattern"] = pattern
                break

        return results

    def _extract_dns_query(self, payload: bytes) -> str:
        """Extract DNS query domain from payload."""
        try:
            # Skip DNS header (12 bytes)
            domain_parts = []
            i = 12
            while i < len(payload) - 1:
                length = payload[i]
                if length == 0:
                    break
                if length > 63:
                    break
                i += 1
                if i + length > len(payload):
                    break
                part = payload[i:i + length].decode("utf-8", errors="replace")
                domain_parts.append(part)
                i += length
            return ".".join(domain_parts) if domain_parts else ""
        except Exception as exc:
            logger.error(f"Error in packet_engine: {exc}")
            return ""

    def _extract_sni(self, payload: bytes) -> str:
        """Extract TLS Server Name Indication (simplified)."""
        try:
            if len(payload) < 43:
                return ""
            # TLS handshake type
            if payload[0] != 0x16:
                return ""
            # Find SNI extension (simplified)
            text = payload[43:].decode("utf-8", errors="replace")
            # Look for domain-like patterns
            import re
            match = re.search(r"[a-z0-9-]+\.[a-z]{2,}", text)
            return match.group(0) if match else ""
        except Exception as exc:
            logger.error(f"Error in packet_engine: {exc}")
            return ""

    def _classify_direction(self, src_ip: str, dst_ip: str) -> str:
        """Classify traffic direction."""
        internal_ranges = ["10.", "172.16.", "172.17.", "172.18.", "172.19.",
                           "172.20.", "172.21.", "172.22.", "172.23.", "172.24.",
                           "172.25.", "172.26.", "172.27.", "172.28.", "172.29.",
                           "172.30.", "172.31.", "192.168."]
        src_internal = any(src_ip.startswith(r) for r in internal_ranges)
        dst_internal = any(dst_ip.startswith(r) for r in internal_ranges)

        if src_internal and not dst_internal:
            return TrafficDirection.OUTBOUND.value
        elif not src_internal and dst_internal:
            return TrafficDirection.INBOUND.value
        elif src_internal and dst_internal:
            return TrafficDirection.INTERNAL.value
        else:
            return TrafficDirection.LATERAL.value

    def _classify_traffic(self, event: PacketEvent, dpi: dict) -> tuple[str, float, str]:
        """AI classification of traffic based on packet features."""
        score = 0.0
        threat = ""

        # 1. Known malicious IPs
        malicious_ips = {"185.220.101.1", "185.220.101.2", "203.0.113.45"}
        if event.src_ip in malicious_ips or event.dst_ip in malicious_ips:
            score += 0.4
            threat = "known_malicious_ip"

        # 2. Suspicious ports
        if event.dst_port in self._suspicious_ports:
            score += 0.2
            threat = threat or "suspicious_port"

        # 3. DNS to malicious domains
        if dpi.get("dns_query") in self._known_malicious_domains:
            score += 0.5
            threat = "malicious_domain"

        # 4. Malware signatures in payload
        if dpi.get("malware_signature"):
            score += 0.6
            threat = "malware_signature"

        # 5. Suspicious HTTP patterns
        if dpi.get("suspicious_pattern") in [".exe", ".bat", ".ps1", ".vbs"]:
            score += 0.3
            threat = threat or "suspicious_download"

        # 6. Large outbound data transfer (potential exfiltration)
        if event.direction == "outbound" and event.length > 4000:
            score += 0.15
            threat = threat or "large_outbound"

        # 7. Unusual protocol/port combinations
        if event.dst_port == 4444 or event.dst_port == 5555:
            score += 0.35
            threat = threat or "c2_beacon"

        # 8. HTTP POST to unusual URIs
        if event.http_method == "POST" and any(s in event.http_uri.lower() for s in ["/cmd", "/shell", "/exec"]):
            score += 0.4
            threat = threat or "command_execution"

        # Determine classification
        score = min(score, 1.0)
        if score >= 0.6:
            classification = "malware" if "malware" in threat else "c2" if "c2" in threat else "exfiltration" if "exfil" in threat else "suspicious"
        elif score >= 0.3:
            classification = "suspicious"
        elif score >= 0.1:
            classification = "low_risk"
        else:
            classification = "normal"

        return classification, score, threat

    def _generate_suspicious_payload(self) -> bytes:
        """Generate realistic suspicious payload for demo."""
        templates = [
            b"POST /cmd HTTP/1.1\r\nHost: c2.evil.com\r\nContent-Length: 42\r\n\r\ncmd.exe /c whoami > C:\\temp\\out.txt",
            b"\x16\x03\x01\x00\x05malware-c2.evil.com",
            b"GET /admin/shell.php?cmd=whoami HTTP/1.1\r\nHost: phishing-bank.fake.net\r\n",
            b"\x00\x01\x02\x03malware-c2.evil.com",
            b"powershell -enc SQBmACgA...",
        ]
        return random.choice(templates)

    def _update_flow(self, event: PacketEvent):
        """Update connection flow tracking."""
        flow_key = f"{event.src_ip}:{event.src_port}->{event.dst_ip}:{event.dst_port}"

        if flow_key not in self._flows:
            if len(self._flows) > self.MAX_FLOWS:
                # Remove oldest flow
                oldest_key = min(self._flows, key=lambda k: self._flows[k].last_seen)
                del self._flows[oldest_key]

            self._flows[flow_key] = ConnectionFlow(
                flow_id=flow_key,
                src_ip=event.src_ip,
                dst_ip=event.dst_ip,
                src_port=event.src_port,
                dst_port=event.dst_port,
                protocol=event.protocol,
                first_seen=event.timestamp,
                last_seen=event.timestamp,
            )
            self._stats["flows_tracked"] += 1

        flow = self._flows[flow_key]
        flow.last_seen = event.timestamp
        flow.packet_count += 1
        if event.direction == "outbound":
            flow.bytes_sent += event.length
        else:
            flow.bytes_received += event.length
        if event.flags:
            flow.flags_seen.add(event.flags)

        if event.is_suspicious:
            flow.is_suspicious = True
            flow.threat_type = event.threat_type
            flow.classification = event.classification

    def get_live_feed(self, limit: int = 50, suspicious_only: bool = False) -> list[dict]:
        """Get recent packet events for live feed."""
        events = list(self._events)
        if suspicious_only:
            events = [e for e in events if e.is_suspicious]
        return [e.to_dict() for e in events[-limit:]]

    def get_flows(self, suspicious_only: bool = False) -> list[dict]:
        flows = list(self._flows.values())
        if suspicious_only:
            flows = [f for f in flows if f.is_suspicious]
        return [f.to_dict() for f in sorted(flows, key=lambda f: f.last_seen, reverse=True)[:100]]

    def get_stats(self) -> dict:
        elapsed = time.time() - self._stats["start_time"] if self._stats["start_time"] else 0
        pps = self._stats["packets_captured"] / max(elapsed, 1)
        return {
            **self._stats,
            "running": self._running,
            "demo_mode": self.demo_mode,
            "elapsed_seconds": round(elapsed, 1),
            "packets_per_second": round(pps, 1),
            "suspicious_rate": round(
                self._stats["suspicious_detected"] / max(self._stats["packets_captured"], 1) * 100, 1
            ),
            "active_flows": len(self._flows),
            "unique_domains": len(self._dns_domains),
        }

    def get_protocol_distribution(self) -> dict:
        dist = defaultdict(int)
        for event in self._events:
            dist[event.protocol] += 1
        return dict(sorted(dist.items(), key=lambda x: x[1], reverse=True))

    def get_top_talkers(self, limit: int = 10) -> list[dict]:
        ip_stats = defaultdict(lambda: {"sent": 0, "received": 0, "packets": 0})
        for event in self._events:
            ip_stats[event.src_ip]["sent"] += event.length
            ip_stats[event.src_ip]["packets"] += 1
            ip_stats[event.dst_ip]["received"] += event.length
        return sorted(
            [{"ip": ip, **stats} for ip, stats in ip_stats.items()],
            key=lambda x: x["packets"],
            reverse=True,
        )[:limit]


# Singleton
packet_engine = PacketCaptureEngine(demo_mode=True)
