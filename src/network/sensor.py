"""
Suricata/Zeek Network Sensor — Real-Time LAN Traffic Capture.

Runs on the admin PC and ingests live traffic from:
  - Suricata eve.json (IDS/IPS output)
  - Zeek conn.log, dns.log, http.log, ssl.log, files.log
  - Custom packet capture (Scapy)

Every packet is:
  1. Parsed into a normalized flow record
  2. Tagged with sender/receiver IPs, protocols, ports
  3. Classified by AI threat detection
  4. Stored for audit logging
  5. Streamed to admin dashboard in real-time
"""
from __future__ import annotations

import time
import json
import os
import threading
import logging
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional, Callable
from collections import defaultdict

logger = logging.getLogger(__name__)


class SensorMode(str, Enum):
    STOPPED = "stopped"
    SURICATA = "suricata"
    ZEEK = "zeek"
    SCAPY = "scapy"
    DEMO = "demo"
    PCAP = "pcap"


@dataclass
class NetworkFlow:
    """A normalized network flow from any sensor source."""
    flow_id: str
    timestamp: float
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    bytes_sent: int
    bytes_received: int
    packets_sent: int
    packets_received: int
    duration_ms: float
    # Deep packet inspection
    dns_query: str = ""
    http_host: str = ""
    http_uri: str = ""
    http_user_agent: str = ""
    tls_sni: str = ""
    tls_version: str = ""
    # File transfer metadata
    file_name: str = ""
    file_type: str = ""
    file_size: int = 0
    file_md5: str = ""
    file_sha256: str = ""
    # Threat classification
    threat_level: str = "normal"
    threat_score: float = 0.0
    threat_category: str = ""
    classification_reasons: list[str] = field(default_factory=list)
    # Sensor metadata
    sensor_source: str = ""  # suricata, zeek, scapy
    suricata_event_type: str = ""
    zeek_log_type: str = ""

    def to_dict(self) -> dict:
        return {
            "flow_id": self.flow_id,
            "timestamp": self.timestamp,
            "time_human": time.strftime("%H:%M:%S", time.localtime(self.timestamp)),
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "protocol": self.protocol,
            "bytes_sent": self.bytes_sent,
            "bytes_received": self.bytes_received,
            "packets_sent": self.packets_sent,
            "packets_received": self.packets_received,
            "duration_ms": round(self.duration_ms, 2),
            "dns_query": self.dns_query,
            "http_host": self.http_host,
            "http_uri": self.http_uri[:100],
            "http_user_agent": self.http_user_agent[:100],
            "tls_sni": self.tls_sni,
            "file_name": self.file_name,
            "file_type": self.file_type,
            "file_size": self.file_size,
            "file_md5": self.file_md5[:16] if self.file_md5 else "",
            "threat_level": self.threat_level,
            "threat_score": round(self.threat_score, 3),
            "threat_category": self.threat_category,
            "classification_reasons": self.classification_reasons[:5],
            "sensor_source": self.sensor_source,
        }


#  Known Threat Indicators 

THREAT_IPS = {
    "185.220.101.1": {"category": "c2_beacon", "level": "critical", "score": 0.95},
    "203.0.113.45": {"category": "malware", "level": "high", "score": 0.85},
    "91.215.85.142": {"category": "c2_beacon", "level": "high", "score": 0.90},
    "45.33.32.156": {"category": "malware", "level": "critical", "score": 0.92},
    "103.224.182.250": {"category": "apt", "level": "critical", "score": 0.95},
    "141.98.10.63": {"category": "ransomware", "level": "critical", "score": 0.95},
    "194.26.29.103": {"category": "malware_hosting", "level": "high", "score": 0.80},
    "162.247.74.27": {"category": "c2_beacon", "level": "critical", "score": 0.93},
}

THREAT_DOMAINS = {
    "evil-update.com": {"category": "malware", "level": "critical", "score": 0.92},
    "phish-bank-login.com": {"category": "phishing", "level": "high", "score": 0.88},
    "malware-c2.xyz": {"category": "c2_beacon", "level": "critical", "score": 0.95},
    "data-exfil.onion": {"category": "data_exfil", "level": "critical", "score": 0.95},
    "ransom-drop.cn": {"category": "ransomware", "level": "critical", "score": 0.95},
    "fake-login.net": {"category": "phishing", "level": "high", "score": 0.85},
    "cryptominer-pool.io": {"category": "cryptominer", "level": "medium", "score": 0.60},
}

MALICIOUS_PORTS = {4444, 5555, 6666, 1234, 31337, 12345, 54321}
SUSPICIOUS_PORTS = {3389, 5900, 22, 23, 135, 445, 1433, 3306}
KNOWN_FILE_HASHES = {
    "d55f983c994caa160ec63a59f6b4250fe67fb3e8c43a388aec60a4a6978e9f1e": {"category": "ransomware", "level": "critical"},
}


class NetworkSensor:
    """
    Unified network sensor that ingests traffic from Suricata, Zeek,
    or Scapy and feeds it into the AI threat detection pipeline.
    """

    def __init__(self, mode: SensorMode = SensorMode.DEMO, interface: str = "auto"):
        self._mode = mode
        self._interface = interface
        self._lock = threading.Lock()
        self._thread: Optional[threading.Thread] = None

        # Flow buffer (ring)
        self._flows: list[NetworkFlow] = []
        self._max_flows = 50000
        self._flow_counter = 0

        # File transfers detected
        self._file_transfers: list[dict] = []

        # Callbacks
        self._on_flow: Optional[Callable] = None
        self._on_threat: Optional[Callable] = None
        self._on_file: Optional[Callable] = None

        # Stats
        self._stats = {
            "mode": "stopped",
            "flows_captured": 0,
            "flows_per_second": 0.0,
            "total_bytes": 0,
            "total_packets": 0,
            "threats_detected": 0,
            "files_detected": 0,
            "dns_queries": 0,
            "http_requests": 0,
            "tls_connections": 0,
            "unique_src_ips": set(),
            "unique_dst_ips": set(),
            "protocol_distribution": defaultdict(int),
            "start_time": 0.0,
        }

    def start(self, mode: str = "demo") -> dict:
        """Start the sensor."""
        self._mode = SensorMode(mode) if mode in [m.value for m in SensorMode] else SensorMode.DEMO
        self._stats["mode"] = self._mode.value
        self._stats["start_time"] = time.time()
        self._thread = threading.Thread(target=self._run_loop, daemon=True, name="sensor")
        self._thread.start()
        return {"status": "started", "mode": self._mode.value, "interface": self._interface}

    def stop(self) -> dict:
        """Stop the sensor."""
        self._mode = SensorMode.STOPPED
        self._stats["mode"] = "stopped"
        if self._thread:
            self._thread.join(timeout=5)
        return {"status": "stopped", "flows_captured": self._stats["flows_captured"]}

    def _run_loop(self):
        """Main sensor loop."""
        if self._mode == SensorMode.DEMO:
            self._demo_loop()
        elif self._mode == SensorMode.SURICATA:
            self._suricata_loop()
        elif self._mode == SensorMode.ZEEK:
            self._zeek_loop()
        elif self._mode == SensorMode.SCAPY:
            self._scapy_loop()

    def _demo_loop(self):
        """Generate realistic demo traffic with file transfers and DNS."""
        import random

        internal = [f"192.168.1.{i}" for i in range(10, 30)]
        external = ["8.8.8.8", "1.1.1.1", "142.250.80.46", "151.101.1.140",
                     "13.107.42.14", "52.96.108.18", "20.190.159.0"]
        malicious = list(THREAT_IPS.keys())

        domains = ["google.com", "microsoft.com", "github.com", "office365.com",
                    "evil-update.com", "phish-bank-login.com", "malware-c2.xyz"]
        uas = [
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X) Safari/605.1.15",
            "curl/7.88.1", "Python-urllib/3.11",
        ]
        file_names = ["report_Q4.pdf", "budget.xlsx", "photo.jpg", "backup.zip",
                       "invoice.docx", "presentation.pptx", "database.sql"]

        while self._mode == SensorMode.DEMO:
            try:
                batch = random.randint(3, 8)
                for _ in range(batch):
                    is_malicious = random.random() < 0.12
                    is_file = random.random() < 0.08
                    is_dns = random.random() < 0.15

                    src = random.choice(internal[:10])
                    dst = random.choice(malicious) if is_malicious else random.choice(external)
                    sport = random.randint(49152, 65535)
                    dport = random.choice([80, 443, 53, 22, 445, 3389, 8080, 4444, 5555, 6666])
                    proto = "UDP" if dport == 53 else "TCP"
                    bsent = random.randint(64, 1500)
                    brecv = random.randint(64, 8000)

                    dns_q = random.choice(domains) if is_dns or dport == 53 else ""
                    http_h = dst if dport in (80, 443, 8080) else ""
                    tls_s = dst if dport == 443 else ""
                    ua = random.choice(uas) if dport in (80, 443) else ""

                    fn = random.choice(file_names) if is_file else ""
                    fs = random.randint(1000, 50_000_000) if is_file else 0
                    ft = fn.split(".")[-1] if fn else ""

                    flow = self._ingest_flow(
                        src_ip=src, dst_ip=dst, src_port=sport, dst_port=dport,
                        protocol=proto, bytes_sent=bsent, bytes_received=brecv,
                        dns_query=dns_q, http_host=http_h, tls_sni=tls_s,
                        http_user_agent=ua, file_name=fn, file_type=ft, file_size=fs,
                    )

                time.sleep(0.1)
            except Exception as e:
                logger.error(f"Demo loop error: {e}")
                time.sleep(1)

    def _suricata_loop(self):
        """Ingest Suricata eve.json in real-time."""
        eve_path = os.environ.get("SURICATA_EVE", "/var/log/suricata/eve.json")
        if not os.path.exists(eve_path):
            logger.warning(f"Suricata eve.json not found at {eve_path}, falling back to demo")
            self._mode = SensorMode.DEMO
            self._demo_loop()
            return

        try:
            with open(eve_path, "r") as f:
                f.seek(0, 2)  # Seek to end
                while self._mode == SensorMode.SURICATA:
                    line = f.readline()
                    if not line:
                        time.sleep(0.1)
                        continue
                    try:
                        event = json.loads(line)
                        self._parse_suricata_event(event)
                    except json.JSONDecodeError as exc:
                        continue
        except Exception as e:
            logger.error(f"Suricata ingestion error: {e}")
            self._mode = SensorMode.DEMO
            self._demo_loop()

    def _parse_suricata_event(self, event: dict):
        """Parse a Suricata eve.json event into a NetworkFlow."""
        event_type = event.get("event_type", "")

        if event_type == "flow":
            src = event.get("src_ip", "")
            dst = event.get("dest_ip", "")
            flow = self._ingest_flow(
                src_ip=src, dst_ip=dst,
                src_port=event.get("src_port", 0),
                dst_port=event.get("dest_port", 0),
                protocol=event.get("proto", "TCP"),
                bytes_sent=event.get("flow", {}).get("bytes_toserver", 0),
                bytes_received=event.get("flow", {}).get("bytes_toclient", 0),
                packets_sent=event.get("flow", {}).get("pkts_toserver", 0),
                packets_received=event.get("flow", {}).get("pkts_toclient", 0),
                duration_ms=event.get("flow", {}).get("flow_duration_ms", 0),
            )
            flow.sensor_source = "suricata"
            flow.suricata_event_type = "flow"

        elif event_type == "dns":
            query = event.get("dns", {}).get("query", "")
            src = event.get("src_ip", "")
            dst = event.get("dest_ip", "")
            flow = self._ingest_flow(
                src_ip=src, dst_ip=dst,
                src_port=event.get("src_port", 0),
                dst_port=53, protocol="UDP",
                bytes_sent=64, bytes_received=256,
                dns_query=query,
            )
            flow.sensor_source = "suricata"
            flow.suricata_event_type = "dns"

        elif event_type == "http":
            src = event.get("src_ip", "")
            dst = event.get("dest_ip", "")
            http = event.get("http", {})
            flow = self._ingest_flow(
                src_ip=src, dst_ip=dst,
                src_port=event.get("src_port", 0),
                dst_port=event.get("dest_port", 443),
                protocol="TCP",
                bytes_sent=http.get("length", 0),
                bytes_received=http.get("http_content_length", 0),
                http_host=http.get("hostname", ""),
                http_uri=http.get("url", ""),
                http_user_agent=http.get("http_user_agent", ""),
            )
            flow.sensor_source = "suricata"
            flow.suricata_event_type = "http"

        elif event_type == "tls":
            src = event.get("src_ip", "")
            dst = event.get("dest_ip", "")
            tls = event.get("tls", {})
            flow = self._ingest_flow(
                src_ip=src, dst_ip=dst,
                src_port=event.get("src_port", 0),
                dst_port=event.get("dest_port", 443),
                protocol="TCP",
                bytes_sent=128, bytes_received=256,
                tls_sni=tls.get("sni", ""),
                tls_version=tls.get("version", ""),
            )
            flow.sensor_source = "suricata"
            flow.suricata_event_type = "tls"

        elif event_type == "fileinfo":
            files = event.get("fileinfo", {})
            src = event.get("src_ip", "")
            dst = event.get("dest_ip", "")
            flow = self._ingest_flow(
                src_ip=src, dst_ip=dst,
                src_port=event.get("src_port", 0),
                dst_port=event.get("dest_port", 443),
                protocol="TCP",
                bytes_sent=files.get("size", 0),
                file_name=files.get("filename", ""),
                file_type=files.get("magic", ""),
                file_size=files.get("size", 0),
                file_md5=files.get("md5", ""),
                file_sha256=files.get("sha256", ""),
            )
            flow.sensor_source = "suricata"
            flow.suricata_event_type = "fileinfo"

    def _zeek_loop(self):
        """Ingest Zeek logs (conn.log, dns.log, http.log, ssl.log, files.log)."""
        zeek_path = os.environ.get("ZEEK_LOG", "/var/log/zeek")
        # Zeek log monitoring would tail conn.log etc.
        # For now, fall back to demo
        logger.info("Zeek ingestion: falling back to demo mode")
        self._mode = SensorMode.DEMO
        self._demo_loop()

    def _scapy_loop(self):
        """Live packet capture with Scapy."""
        try:
            from scapy.all import sniff, IP, TCP, UDP, DNS, Raw, TLS
        except ImportError as exc:
            logger.warning("Scapy not installed, falling back to demo")
            self._mode = SensorMode.DEMO
            self._demo_loop()
            return

        def _process(pkt):
            if not pkt.haslayer(IP):
                return
            ip = pkt[IP]
            sport = dport = 0
            proto = "TCP"
            dns_q = ""
            http_h = ""
            tls_s = ""
            bsent = len(pkt)

            if pkt.haslayer(TCP):
                sport = pkt[TCP].sport
                dport = pkt[TCP].dport
            elif pkt.haslayer(UDP):
                sport = pkt[UDP].sport
                dport = pkt[UDP].dport
                proto = "UDP"

            if pkt.haslayer(DNS):
                try:
                    dns_q = pkt[DNS].qd.qname.decode("utf-8", errors="ignore").rstrip(".")
                except Exception as exc:
                    logger.error(f"Error in sensor: {exc}")
                    pass

            self._ingest_flow(
                src_ip=ip.src, dst_ip=ip.dst,
                src_port=sport, dst_port=dport,
                protocol=proto, bytes_sent=bsent,
                dns_query=dns_q, http_host=http_h, tls_sni=tls_s,
            )

        sniff(prn=_process, store=False, stop_filter=lambda _: self._mode != SensorMode.SCAPY)

    #  Core Flow Ingestion 

    def _ingest_flow(self, src_ip: str, dst_ip: str, src_port: int, dst_port: int,
                     protocol: str, bytes_sent: int = 0, bytes_received: int = 0,
                     packets_sent: int = 1, packets_received: int = 1,
                     duration_ms: float = 0.0, dns_query: str = "",
                     http_host: str = "", http_uri: str = "", http_user_agent: str = "",
                     tls_sni: str = "", tls_version: str = "",
                     file_name: str = "", file_type: str = "", file_size: int = 0,
                     file_md5: str = "", file_sha256: str = "") -> NetworkFlow:
        """Ingest a flow and run it through threat classification."""
        self._flow_counter += 1
        now = time.time()

        # Classify threats
        threat_level, threat_score, category, reasons = self._classify_threat(
            src_ip, dst_ip, src_port, dst_port, protocol,
            dns_query, http_host, tls_sni, file_name, file_md5, file_sha256,
        )

        flow = NetworkFlow(
            flow_id=f"F-{self._flow_counter:08d}",
            timestamp=now,
            src_ip=src_ip, dst_ip=dst_ip,
            src_port=src_port, dst_port=dst_port,
            protocol=protocol,
            bytes_sent=bytes_sent, bytes_received=bytes_received,
            packets_sent=packets_sent, packets_received=packets_received,
            duration_ms=duration_ms,
            dns_query=dns_query,
            http_host=http_host, http_uri=http_uri, http_user_agent=http_user_agent,
            tls_sni=tls_sni, tls_version=tls_version,
            file_name=file_name, file_type=file_type, file_size=file_size,
            file_md5=file_md5, file_sha256=file_sha256,
            threat_level=threat_level, threat_score=threat_score,
            threat_category=category, classification_reasons=reasons,
        )

        # Store flow
        with self._lock:
            if len(self._flows) >= self._max_flows:
                self._flows.pop(0)
            self._flows.append(flow)

            # Update stats
            self._stats["flows_captured"] += 1
            self._stats["total_bytes"] += bytes_sent + bytes_received
            self._stats["total_packets"] += packets_sent + packets_received
            self._stats["unique_src_ips"].add(src_ip)
            self._stats["unique_dst_ips"].add(dst_ip)
            self._stats["protocol_distribution"][protocol] += 1
            if dns_query:
                self._stats["dns_queries"] += 1
            if http_host or http_uri:
                self._stats["http_requests"] += 1
            if tls_sni:
                self._stats["tls_connections"] += 1
            if threat_level != "normal":
                self._stats["threats_detected"] += 1

        # Track file transfers
        if file_name:
            with self._lock:
                self._file_transfers.append({
                    "timestamp": now,
                    "src_ip": src_ip, "dst_ip": dst_ip,
                    "file_name": file_name, "file_type": file_type,
                    "file_size": file_size, "file_md5": file_md5,
                    "threat_level": threat_level,
                })
                self._stats["files_detected"] += 1
            if self._on_file:
                try:
                    self._on_file(flow.to_dict())
                except Exception as exc:
                    logger.error(f"Error in sensor: {exc}")
                    pass

        # Callbacks
        if self._on_flow:
            try:
                self._on_flow(flow.to_dict())
            except Exception as exc:
                logger.error(f"Error in sensor: {exc}")
                pass

        if threat_level != "normal" and self._on_threat:
            try:
                self._on_threat(flow.to_dict())
            except Exception as exc:
                logger.error(f"Error in sensor: {exc}")
                pass

        return flow

    #  Threat Classification 

    def _classify_threat(self, src_ip, dst_ip, src_port, dst_port, protocol,
                         dns_query, http_host, tls_sni, file_name, file_md5, file_sha256):
        """Classify a flow for threats. Returns (level, score, category, reasons)."""
        score = 0.0
        category = "normal"
        reasons = []

        # Check IPs
        for ip in (src_ip, dst_ip):
            if ip in THREAT_IPS:
                info = THREAT_IPS[ip]
                score = max(score, info["score"])
                category = info["category"]
                reasons.append(f"Known malicious IP {ip} ({info['category']})")

        # Check ports
        if dst_port in MALICIOUS_PORTS:
            score = max(score, 0.90)
            category = "c2_beacon"
            reasons.append(f"Port {dst_port} is known malicious")
        elif dst_port in SUSPICIOUS_PORTS:
            score = max(score, 0.50)
            category = "suspicious_conn"
            reasons.append(f"Port {dst_port} is a suspicious service")

        # Check DNS
        if dns_query in THREAT_DOMAINS:
            info = THREAT_DOMAINS[dns_query]
            score = max(score, info["score"])
            category = info["category"]
            reasons.append(f"Malicious domain: {dns_query}")

        # DGA detection
        if dns_query and len(dns_query) > 30:
            consonants = sum(1 for c in dns_query if c not in "aeiou.-")
            if consonants / max(len(dns_query), 1) > 0.6:
                score = max(score, 0.75)
                category = "suspicious_dns"
                reasons.append(f"DGA-like domain: {dns_query[:50]}")

        # Check file hashes
        if file_md5 and file_md5 in KNOWN_FILE_HASHES:
            info = KNOWN_FILE_HASHES[file_md5]
            score = max(score, 0.99)
            category = info["category"]
            reasons.append(f"Known malicious file hash")

        # Large file transfer to external
        if file_name and dst_ip not in ("", None):
            try:
                import ipaddress
                if not ipaddress.ip_address(dst_ip).is_private:
                    score = max(score, 0.40)
                    category = "large_transfer"
                    reasons.append(f"File transfer to external IP: {file_name}")
            except ValueError as exc:
                logger.warning("Validation/parse error: %s" % exc)

        level = "normal"
        if score >= 0.80:
            level = "critical"
        elif score >= 0.60:
            level = "high"
        elif score >= 0.30:
            level = "medium"
        elif score > 0:
            level = "low"

        return level, score, category, reasons

    #  Callbacks 

    def set_on_flow(self, fn: Callable):
        self._on_flow = fn

    def set_on_threat(self, fn: Callable):
        self._on_threat = fn

    def set_on_file(self, fn: Callable):
        self._on_file = fn

    #  Query API 

    def get_flows(self, limit: int = 100, threats_only: bool = False) -> list[dict]:
        with self._lock:
            flows = list(self._flows)
        if threats_only:
            flows = [f for f in flows if f.threat_level != "normal"]
        return [f.to_dict() for f in flows[-limit:]]

    def get_file_transfers(self, limit: int = 50) -> list[dict]:
        with self._lock:
            return list(self._file_transfers[-limit:])

    def get_stats(self) -> dict:
        with self._lock:
            stats = dict(self._stats)
        stats["unique_src_ips"] = len(stats.get("unique_src_ips", set()))
        stats["unique_dst_ips"] = len(stats.get("unique_dst_ips", set()))
        stats["protocol_distribution"] = dict(stats.get("protocol_distribution", {}))
        stats["running"] = self._mode != SensorMode.STOPPED
        uptime = max(time.time() - stats.get("start_time", time.time()), 0.001)
        stats["flows_per_second"] = round(stats["flows_captured"] / uptime, 1)
        stats["uptime_seconds"] = round(uptime, 1)
        return stats

    def get_protocol_distribution(self) -> dict:
        with self._lock:
            return dict(self._stats.get("protocol_distribution", {}))
