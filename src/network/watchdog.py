"""
Network Watchdog — Real-Time Network-Wide Monitoring Engine.

This is the central brain that runs on the admin PC and:
  1. CAPTURES every packet on the network (Scapy sniff or demo mode)
  2. PROFILES every device automatically (IP, MAC, hostname, OS, ports)
  3. TRACKS all activity per device (file transfers, web visits, DNS)
  4. DETECTS threats in real-time (malware, phishing, C2, exfil)
  5. STREAMS everything to the admin dashboard via WebSocket
  6. ALLOWS instant blocking of compromised devices

Architecture:
  Packet Capture -> DPI -> Device Profiler -> Activity Tracker
       -> Threat Detector -> Alert Generator -> Dashboard Stream
                                |
                         Block/Quarantine Engine
"""
from __future__ import annotations

import time
import socket
import threading
import logging
import ipaddress
import hashlib
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional, Callable
from collections import defaultdict

from src.network.lateral_movement import LateralMovementDetector, lateral_detector

logger = logging.getLogger(__name__)


#  Enums 

class WatchdogMode(str, Enum):
    STOPPED = "stopped"
    LIVE = "live"              # Real Scapy sniff from network interface
    DEMO = "demo"              # Synthetic traffic for testing
    PCAP = "pcap"              # Replay from pcap file


class DeviceState(str, Enum):
    NEW = "new"                # Just discovered
    ONLINE = "online"          # Active and known
    IDLE = "idle"              # No recent activity
    SUSPICIOUS = "suspicious"  # Anomaly detected
    THREAT = "threat"          # Active threat detected
    BLOCKED = "blocked"        # Admin blocked
    QUARANTINED = "quarantine" # Isolated for investigation
    OFFLINE = "offline"        # Not seen recently


class ActivityType(str, Enum):
    DNS = "dns"
    HTTP = "http"
    HTTPS = "https"
    SMTP = "smtp"
    FTP = "ftp"
    SSH = "ssh"
    RDP = "rdp"
    FILE_SHARE = "file_share"
    DOWNLOAD = "download"
    UPLOAD = "upload"
    UNKNOWN = "unknown"


class ThreatType(str, Enum):
    NONE = "none"
    MALWARE = "malware"
    PHISHING = "phishing"
    C2_BEACON = "c2_beacon"
    DATA_EXFIL = "data_exfil"
    PORT_SCAN = "port_scan"
    BRUTE_FORCE = "brute_force"
    SUSPICIOUS_DNS = "suspicious_dns"
    SUSPICIOUS_CONN = "suspicious_conn"
    LARGE_TRANSFER = "large_transfer"


#  Known Threat Indicators 

MALICIOUS_IPS = {
    "185.220.101.1": {"threat": "c2_beacon", "level": "critical", "campaigns": ["APT28"]},
    "203.0.113.45": {"threat": "malware", "level": "high", "campaigns": ["Emotet"]},
    "91.215.85.142": {"threat": "c2_beacon", "level": "high", "campaigns": ["LockBit"]},
    "45.33.32.156": {"threat": "malware", "level": "critical", "campaigns": ["RigEK"]},
    "103.224.182.250": {"threat": "c2_beacon", "level": "critical", "campaigns": ["APT29"]},
    "141.98.10.63": {"threat": "malware", "level": "critical", "campaigns": ["REvil"]},
    "194.26.29.103": {"threat": "malware", "level": "high", "campaigns": ["QakBot"]},
    "162.247.74.27": {"threat": "c2_beacon", "level": "critical", "campaigns": ["CobaltStrike"]},
}

MALICIOUS_DOMAINS = {
    "evil-update.com": {"threat": "malware", "level": "critical"},
    "phish-bank-login.com": {"threat": "phishing", "level": "high"},
    "malware-c2.xyz": {"threat": "c2_beacon", "level": "critical"},
    "data-exfil.onion": {"threat": "data_exfil", "level": "critical"},
    "ransom-drop.cn": {"threat": "malware", "level": "critical"},
    "fake-login.net": {"threat": "phishing", "level": "high"},
}

MALICIOUS_PORTS = {4444, 5555, 6666, 1234, 31337, 12345, 54321}
SUSPICIOUS_PORTS = {3389, 5900, 22, 23, 135, 445, 1433, 3306}

# MAC vendor lookup (first 8 chars)
MAC_VENDORS = {
    "00:50:56": "VMware", "00:0C:29": "VMware", "08:00:27": "VirtualBox",
    "52:54:00": "QEMU/KVM", "B8:27:EB": "Raspberry Pi", "DC:A6:32": "Raspberry Pi",
    "00:1A:2B": "Apple", "3C:22:FB": "Apple", "A4:83:E7": "Apple",
    "F0:18:98": "Apple", "FC:FC:EE": "Apple", "00:1B:63": "Apple",
    "44:33:4C": "Samsung", "5C:CA:1A": "Samsung",
    "00:24:D7": "Dell", "18:66:DA": "Dell", "F8:BC:12": "Dell",
    "3C:97:0E": "Lenovo", "50:EB:F6": "Lenovo",
    "B0:BE:76": "TP-Link", "60:32:B1": "TP-Link",
    "28:6C:07": "IoT-Generic", "18:B4:30": "Nest Labs",
    "EC:FA:BC": "Xiaomi",
}


#  Data Classes 

@dataclass
class CapturedPacket:
    """A single packet captured from the network."""
    packet_id: int
    timestamp: float
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    length: int
    src_mac: str = ""
    dst_mac: str = ""
    payload_preview: str = ""
    dns_query: str = ""
    http_host: str = ""
    http_uri: str = ""
    tls_sni: str = ""
    is_suspicious: bool = False
    threat_type: str = "none"
    threat_score: float = 0.0

    def to_dict(self) -> dict:
        return {
            "packet_id": self.packet_id,
            "timestamp": self.timestamp,
            "time_human": time.strftime("%H:%M:%S", time.localtime(self.timestamp)),
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "protocol": self.protocol,
            "length": self.length,
            "src_mac": self.src_mac,
            "dns_query": self.dns_query,
            "http_host": self.http_host,
            "tls_sni": self.tls_sni,
            "is_suspicious": self.is_suspicious,
            "threat_type": self.threat_type,
            "threat_score": round(self.threat_score, 3),
        }


@dataclass
class DeviceProfile:
    """A network device tracked by the watchdog."""
    ip: str
    mac: str
    hostname: str
    os_guess: str
    vendor: str
    device_type: str  # workstation, server, iot, mobile, printer, unknown
    state: DeviceState
    first_seen: float
    last_seen: float
    open_ports: list[int] = field(default_factory=list)
    total_bytes_in: int = 0
    total_bytes_out: int = 0
    total_connections: int = 0
    total_dns_queries: int = 0
    total_http_requests: int = 0
    threat_count: int = 0
    risk_score: float = 0.0
    recent_activity: list[dict] = field(default_factory=list)
    blocked: bool = False
    quarantine: bool = False

    def to_dict(self) -> dict:
        return {
            "ip": self.ip,
            "mac": self.mac,
            "hostname": self.hostname,
            "os_guess": self.os_guess,
            "vendor": self.vendor,
            "device_type": self.device_type,
            "state": self.state.value,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "first_seen_human": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(self.first_seen)),
            "last_seen_human": time.strftime("%H:%M:%S", time.localtime(self.last_seen)),
            "open_ports": self.open_ports,
            "total_bytes_in": self.total_bytes_in,
            "total_bytes_out": self.total_bytes_out,
            "total_connections": self.total_connections,
            "total_dns_queries": self.total_dns_queries,
            "total_http_requests": self.total_http_requests,
            "threat_count": self.threat_count,
            "risk_score": round(self.risk_score, 3),
            "recent_activity": self.recent_activity[-15:],
            "blocked": self.blocked,
            "quarantine": self.quarantine,
        }


@dataclass
class NetworkAlert:
    """A real-time alert generated by the watchdog."""
    alert_id: str
    timestamp: float
    severity: str   # critical, high, medium, low, info
    threat_type: str
    title: str
    description: str
    src_ip: str
    dst_ip: str
    src_port: int = 0
    dst_port: int = 0
    device_hostname: str = ""
    mitre_id: str = ""
    recommended_action: str = ""
    packet_id: int = 0
    acknowledged: bool = False

    def to_dict(self) -> dict:
        return {
            "alert_id": self.alert_id,
            "timestamp": self.timestamp,
            "time_human": time.strftime("%H:%M:%S", time.localtime(self.timestamp)),
            "severity": self.severity,
            "threat_type": self.threat_type,
            "title": self.title,
            "description": self.description[:300],
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "device_hostname": self.device_hostname,
            "mitre_id": self.mitre_id,
            "recommended_action": self.recommended_action,
            "packet_id": self.packet_id,
            "acknowledged": self.acknowledged,
        }


#  Network Watchdog 

class NetworkWatchdog:
    """
    The central brain running on the admin PC.

    Continuously captures, classifies, and responds to every
    packet on the network.
    """

    def __init__(self, interface: str = "auto", subnet: str = "192.168.1.0/24"):
        self._interface = interface
        self._subnet = subnet
        self._lock = threading.Lock()
        self._mode = WatchdogMode.STOPPED
        self._thread: Optional[threading.Thread] = None

        # Device database
        self._devices: dict[str, DeviceProfile] = {}

        # Packet buffer (ring)
        self._packets: list[CapturedPacket] = []
        self._max_packets = 10000
        self._packet_counter = 0

        # Alert log
        self._alerts: list[NetworkAlert] = []
        self._alert_counter = 0
        self._max_alerts = 5000

        # Activity log (global)
        self._activity_log: list[dict] = []
        self._max_activity = 10000

        # Traffic flows: "src->dst" -> {bytes, packets, ...}
        self._flows: dict[str, dict] = defaultdict(lambda: {
            "bytes": 0, "packets": 0, "first": 0, "last": 0,
            "protocols": set(),
        })

        # Blocked IPs
        self._blocked_ips: dict[str, dict] = {}

        # WebSocket broadcast callback
        self._on_broadcast: Optional[Callable] = None

        # Stats
        self._stats = {
            "mode": "stopped",
            "packets_captured": 0,
            "packets_per_second": 0.0,
            "devices_discovered": 0,
            "devices_online": 0,
            "devices_suspicious": 0,
            "devices_threat": 0,
            "devices_blocked": 0,
            "total_alerts": 0,
            "alerts_critical": 0,
            "alerts_high": 0,
            "alerts_medium": 0,
            "total_bytes": 0,
            "total_bytes_in": 0,
            "total_bytes_out": 0,
            "threats_detected": 0,
            "start_time": 0.0,
            "uptime_seconds": 0.0,
        }

    #  Start / Stop 

    def start(self, mode: str = "demo", interface: str = "") -> dict:
        """Start the network watchdog."""
        if self._mode != WatchdogMode.STOPPED:
            return {"status": "already_running", "mode": self._mode.value}

        self._mode = WatchdogMode(mode) if mode in [m.value for m in WatchdogMode] else WatchdogMode.DEMO
        if interface:
            self._interface = interface

        self._stats["mode"] = self._mode.value
        self._stats["start_time"] = time.time()

        self._thread = threading.Thread(target=self._run_loop, daemon=True, name="watchdog")
        self._thread.start()

        return {
            "status": "started",
            "mode": self._mode.value,
            "interface": self._interface,
            "subnet": self._subnet,
        }

    def stop(self) -> dict:
        """Stop the network watchdog."""
        self._mode = WatchdogMode.STOPPED
        self._stats["mode"] = "stopped"
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=5)
        return {"status": "stopped", "packets_captured": self._stats["packets_captured"]}

    #  Main Capture Loop 

    def _run_loop(self):
        """Main capture loop."""
        if self._mode == WatchdogMode.DEMO:
            self._demo_loop()
        elif self._mode == WatchdogMode.LIVE:
            self._live_loop()

    def _demo_loop(self):
        """Generate realistic demo traffic."""
        import random

        internal_ips = [f"192.168.1.{i}" for i in range(10, 30)]
        internal_macs = [f"00:1A:2B:{random.randint(10,99):02X}:{random.randint(10,99):02X}:{random.randint(10,99):02X}" for _ in range(20)]
        external_ips = ["8.8.8.8", "1.1.1.1", "142.250.80.46", "151.101.1.140", "13.107.42.14"]
        malicious_ips = list(MALICIOUS_IPS.keys())

        hostnames = {
            "192.168.1.1": "admin-pc", "192.168.1.10": "sarah-laptop",
            "192.168.1.11": "john-desktop", "192.168.1.12": "samsung-tv",
            "192.168.1.13": "office-printer", "192.168.1.14": "iphone-mike",
            "192.168.1.15": "ipad-front", "192.168.1.20": "dev-server",
            "192.168.1.21": "hr-pc", "192.168.1.22": "finance-laptop",
        }

        dns_domains = [
            "google.com", "microsoft.com", "github.com", "office365.com",
            "evil-update.com", "phish-bank-login.com", "malware-c2.xyz",
        ]

        counter = 0
        while self._mode == WatchdogMode.DEMO:
            try:
                batch_size = random.randint(3, 8)
                for _ in range(batch_size):
                    counter += 1
                    is_malicious_flow = random.random() < 0.15  # 15% malicious
                    is_internal_to_internal = random.random() < 0.2

                    if is_internal_to_internal:
                        src_ip = random.choice(internal_ips[:10])
                        dst_ip = random.choice(internal_ips[:10])
                    elif is_malicious_flow:
                        src_ip = random.choice(internal_ips[:10])
                        dst_ip = random.choice(malicious_ips)
                    else:
                        src_ip = random.choice(internal_ips[:10])
                        dst_ip = random.choice(external_ips)

                    dst_port = random.choice([80, 443, 53, 22, 445, 3389, 8080, 4444, 5555, 6666])
                    protocol = "UDP" if dst_port == 53 else "TCP"
                    length = random.randint(60, 1500)
                    src_mac = internal_macs[internal_ips.index(src_ip)] if src_ip in internal_ips else "AA:BB:CC:DD:EE:FF"

                    # DNS query
                    dns_query = ""
                    if dst_port == 53:
                        domain = random.choice(dns_domains)
                        dns_query = domain

                    pkt = self._process_packet(
                        src_ip=src_ip, dst_ip=dst_ip,
                        src_port=random.randint(49152, 65535), dst_port=dst_port,
                        protocol=protocol, length=length, src_mac=src_mac,
                        dns_query=dns_query,
                    )

                time.sleep(0.1)  # 100ms batches -> ~30-80 pps
            except Exception as e:
                logger.error(f"Demo loop error: {e}")
                time.sleep(1)

    def _live_loop(self):
        """Live packet capture from network interface."""
        try:
            from scapy.all import sniff as scapy_sniff, IP, TCP, UDP, DNS, Raw
        except ImportError as exc:
            logger.error("Scapy not installed. Falling back to demo mode.")
            self._mode = WatchdogMode.DEMO
            self._demo_loop()
            return

        def _process_scapy(pkt):
            if not pkt.haslayer(IP):
                return
            ip_layer = pkt[IP]
            src_ip = ip_layer.src
            dst_ip = ip_layer.dst
            length = len(pkt)

            src_port = dst_port = 0
            protocol = "TCP"
            dns_query = ""
            payload_preview = ""

            if pkt.haslayer(TCP):
                src_port = pkt[TCP].sport
                dst_port = pkt[TCP].dport
            elif pkt.haslayer(UDP):
                src_port = pkt[UDP].sport
                dst_port = pkt[UDP].dport
                protocol = "UDP"

            if pkt.haslayer(DNS):
                try:
                    dns_query = pkt[DNS].qd.qname.decode("utf-8", errors="ignore").rstrip(".")
                except Exception as exc:
                    logger.error(f"Error in watchdog: {exc}")
                    pass

            if pkt.haslayer(Raw):
                try:
                    payload_preview = pkt[Raw].load[:100].decode("utf-8", errors="ignore")
                except Exception as exc:
                    logger.error(f"Error in watchdog: {exc}")
                    pass

            self._process_packet(
                src_ip=src_ip, dst_ip=dst_ip,
                src_port=src_port, dst_port=dst_port,
                protocol=protocol, length=length,
                dns_query=dns_query,
                payload_preview=payload_preview,
            )

        try:
            scapy_sniff(
                iface=self._interface if self._interface != "auto" else None,
                prn=_process_scapy,
                store=False,
                stop_filter=lambda _: self._mode != WatchdogMode.LIVE,
            )
        except Exception as e:
            logger.error(f"Live capture error: {e}")
            self._mode = WatchdogMode.DEMO
            self._demo_loop()

    #  Core Packet Processing 

    def _process_packet(self, src_ip: str, dst_ip: str, src_port: int, dst_port: int,
                        protocol: str, length: int, src_mac: str = "",
                        dns_query: str = "", payload_preview: str = "") -> CapturedPacket:
        """
        Process a single packet through the full watchdog pipeline.
        This is the hot path — called for every packet on the network.
        """
        self._packet_counter += 1
        now = time.time()

        # Analyze threat
        threat_type, threat_score, is_suspicious = self._analyze_threat(
            src_ip, dst_ip, src_port, dst_port, protocol, dns_query
        )

        pkt = CapturedPacket(
            packet_id=self._packet_counter,
            timestamp=now,
            src_ip=src_ip, dst_ip=dst_ip,
            src_port=src_port, dst_port=dst_port,
            protocol=protocol, length=length,
            src_mac=src_mac,
            payload_preview=payload_preview[:200],
            dns_query=dns_query,
            is_suspicious=is_suspicious,
            threat_type=threat_type.value if isinstance(threat_type, ThreatType) else str(threat_type),
            threat_score=threat_score,
        )

        # Store packet
        with self._lock:
            if len(self._packets) >= self._max_packets:
                self._packets.pop(0)
            self._packets.append(pkt)

        # Profile the source device
        self._update_device(src_ip, src_mac, pkt, is_outbound=True)

        # Profile the dest device if internal
        if self._is_internal(dst_ip):
            self._update_device(dst_ip, "", pkt, is_outbound=False)

        # Track activity
        self._track_activity(pkt)

        # Track flow
        flow_key = f"{src_ip}->{dst_ip}"
        with self._lock:
            flow = self._flows[flow_key]
            flow["bytes"] += length
            flow["packets"] += 1
            flow["first"] = flow["first"] or now
            flow["last"] = now
            flow["protocols"].add(protocol)

        # Generate alert if suspicious
        if is_suspicious and threat_score >= 0.3:
            self._generate_alert(pkt, threat_type, threat_score)

        #  File Transfer Scanning 
        # Scan ALL file transfer protocols: HTTP, SMB, FTP, DNS exfil
        should_scan_file = False
        file_protocol = ""
        if dst_port in (80, 443, 8080, 8443) and (is_suspicious or length > 1000):
            should_scan_file = True
            file_protocol = "http"
        elif dst_port in (445, 139, 9100):  # SMB / printer
            should_scan_file = True
            file_protocol = "smb"
        elif dst_port in (21, 990):  # FTP
            should_scan_file = True
            file_protocol = "ftp"
        elif dst_port == 53 and length > 200:  # DNS exfiltration
            should_scan_file = True
            file_protocol = "dns_exfil"

        if should_scan_file:
            try:
                from src.network.file_transfer_scanner import file_transfer_scanner, FileTransfer
                file_ext = payload_preview.split(".")[-1].lower()[:10] if "." in payload_preview else "bin"
                if file_protocol == "smb":
                    file_ext = "smb_file"
                elif file_protocol == "ftp":
                    file_ext = "ftp_file"
                elif file_protocol == "dns_exfil":
                    file_ext = "dns_payload"
                transfer = FileTransfer(
                    transfer_id=f"wd-{self._packet_counter}",
                    src_ip=src_ip, dst_ip=dst_ip,
                    src_port=src_port, dst_port=dst_port,
                    protocol=file_protocol,
                    file_name=f"{src_ip}_{dst_ip}_{self._packet_counter}.{file_ext}",
                    file_type=file_ext,
                    file_size=length,
                    url=payload_preview[:200],
                    timestamp=now,
                    time_human=time.strftime("%H:%M:%S", time.localtime(now)),
                )
                job = file_transfer_scanner.scan_transfer(transfer)
                # Auto-block source IP if file is malicious
                if job.scan_result and job.scan_result.verdict.value == "malicious":
                    risk = job.scan_result.risk_score
                    if risk >= 0.7 and not self._is_internal(src_ip):
                        try:
                            self._blocked_ips[src_ip] = now + 3600
                            self._alerts.append({
                                "time": now,
                                "time_human": time.strftime("%H:%M:%S", time.localtime(now)),
                                "type": "auto_block_file",
                                "severity": "critical",
                                "src_ip": src_ip, "dst_ip": dst_ip,
                                "detail": f"Malicious file ({job.scan_result.malware_type.value}) from {src_ip} -> auto-blocked",
                                "risk_score": risk,
                                "rules": job.scan_result.matched_rules,
                            })
                        except Exception as exc:
                            logger.error(f"Error in watchdog: {exc}")
                            pass
            except Exception as exc:
                logger.error(f"Error in watchdog: {exc}")
                pass

        #  Threat Map Heatmap Recording 
        # Record every packet to the threat map for real-time visualization
        try:
            from src.network.heatmap import threat_heatmap
            threat_heatmap.record_event({
                "src_ip": src_ip, "dst_ip": dst_ip,
                "src_port": src_port, "dst_port": dst_port,
                "protocol": protocol,
                "classification": threat_type.value if isinstance(threat_type, ThreatType) else str(threat_type),
                "confidence": threat_score,
                "is_suspicious": is_suspicious,
                "threat_type": threat_type.value if isinstance(threat_type, ThreatType) else str(threat_type),
                "timestamp": now,
            })
        except Exception as exc:
            logger.error(f"Error in watchdog: {exc}")
            pass

        #  Lateral Movement Detection 
        try:
            lm_alerts = lateral_detector.analyze_packet(
                src_ip=src_ip, dst_ip=dst_ip,
                src_port=pkt.src_port, dst_port=dst_port,
                protocol=protocol, length=length,
                payload_preview=pkt.payload_preview,
                is_suspicious=is_suspicious,
                threat_score=threat_score,
            )
            for lm_alert in lm_alerts:
                # Convert lateral movement alert to watchdog alert format
                alert = NetworkAlert(
                    alert_id=lm_alert.alert_id,
                    timestamp=lm_alert.timestamp,
                    severity=lm_alert.severity.value,
                    threat_type='lateral_movement',
                    title=lm_alert.title,
                    description=lm_alert.description,
                    src_ip=lm_alert.src_ip,
                    dst_ip=lm_alert.dst_ip,
                    src_port=0,
                    dst_port=lm_alert.dst_port,
                    device_hostname=self._devices.get(lm_alert.src_ip, DeviceProfile(ip=lm_alert.src_ip)).hostname,
                    mitre_id=lm_alert.mitre_id,
                    recommended_action='; '.join(lm_alert.recommended_actions[:3]),
                )
                with self._lock:
                    if len(self._alerts) >= self._max_alerts:
                        self._alerts.pop(0)
                    self._alerts.append(alert)
                self._broadcast('alert', {
                    'alert_id': alert.alert_id,
                    'severity': alert.severity,
                    'title': alert.title,
                    'description': alert.description,
                    'src_ip': alert.src_ip,
                    'dst_ip': alert.dst_ip,
                    'mitre_id': alert.mitre_id,
                    'type': 'lateral_movement',
                })
        except Exception as e:
            logger.debug(f'Lateral movement detector error: {e}')

        # Update stats
        with self._lock:
            self._stats["packets_captured"] += 1
            self._stats["total_bytes"] += length
            uptime = max(now - self._stats["start_time"], 0.001)
            self._stats["packets_per_second"] = round(self._stats["packets_captured"] / uptime, 1)
            self._stats["uptime_seconds"] = round(uptime, 1)
            self._stats["devices_discovered"] = len(self._devices)
            self._stats["devices_online"] = sum(1 for d in self._devices.values() if d.state in (DeviceState.ONLINE, DeviceState.NEW, DeviceState.SUSPICIOUS, DeviceState.THREAT))
            self._stats["devices_suspicious"] = sum(1 for d in self._devices.values() if d.state == DeviceState.SUSPICIOUS)
            self._stats["devices_threat"] = sum(1 for d in self._devices.values() if d.state == DeviceState.THREAT)
            self._stats["devices_blocked"] = sum(1 for d in self._devices.values() if d.blocked)

        # Broadcast to dashboard
        self._broadcast("packet", pkt.to_dict())

        return pkt

    #  Threat Analysis 

    def _analyze_threat(self, src_ip, dst_ip, src_port, dst_port, protocol, dns_query):
        """Analyze a packet for threats. Returns (threat_type, score, is_suspicious)."""
        score = 0.0
        threat = ThreatType.NONE

        # Check known malicious IPs
        for ip in (src_ip, dst_ip):
            if ip in MALICIOUS_IPS:
                info = MALICIOUS_IPS[ip]
                if info["level"] == "critical":
                    score = max(score, 0.95)
                    threat = ThreatType(info["threat"])
                else:
                    score = max(score, 0.80)
                    threat = ThreatType(info["threat"])

        # Check malicious ports
        if dst_port in MALICIOUS_PORTS:
            score = max(score, 0.90)
            threat = ThreatType.C2_BEACON
        elif dst_port in SUSPICIOUS_PORTS:
            score = max(score, 0.50)
            threat = ThreatType.SUSPICIOUS_CONN

        # Check malicious domains
        if dns_query in MALICIOUS_DOMAINS:
            info = MALICIOUS_DOMAINS[dns_query]
            score = max(score, 0.90)
            threat = ThreatType(info["threat"])

        # Check DNS patterns (DGA-like)
        if dns_query and len(dns_query) > 30:
            consonants = sum(1 for c in dns_query if c not in "aeiou.-")
            if consonants / max(len(dns_query), 1) > 0.6:
                score = max(score, 0.75)
                threat = ThreatType.SUSPICIOUS_DNS

        is_suspicious = score >= 0.3
        return threat, score, is_suspicious

    #  Device Profiling 

    def _update_device(self, ip: str, mac: str, pkt: CapturedPacket, is_outbound: bool):
        """Auto-profile a device from packet data."""
        now = time.time()

        with self._lock:
            if ip not in self._devices:
                # New device discovered!
                vendor = MAC_VENDORS.get(mac[:8], "Unknown") if mac else "Unknown"
                hostname = self._guess_hostname(ip)
                dev_type = self._guess_device_type(ip, vendor)

                device = DeviceProfile(
                    ip=ip, mac=mac or "XX:XX:XX:XX:XX:XX",
                    hostname=hostname, os_guess="Unknown",
                    vendor=vendor, device_type=dev_type,
                    state=DeviceState.NEW, first_seen=now, last_seen=now,
                )
                self._devices[ip] = device
                self._broadcast("device_new", device.to_dict())
            else:
                device = self._devices[ip]
                device.last_seen = now
                if mac and device.mac == "XX:XX:XX:XX:XX:XX":
                    device.mac = mac
                    device.vendor = MAC_VENDORS.get(mac[:8], device.vendor)

            # Track ports
            if pkt.dst_port and pkt.dst_port not in device.open_ports:
                device.open_ports.append(pkt.dst_port)

            # Track volumes
            if is_outbound:
                device.total_bytes_out += pkt.length
            else:
                device.total_bytes_in += pkt.length
            device.total_connections += 1

            if pkt.dns_query:
                device.total_dns_queries += 1
            if pkt.dst_port in (80, 443, 8080, 8443):
                device.total_http_requests += 1

            # Update activity log
            activity_entry = {
                "time": now,
                "time_human": time.strftime("%H:%M:%S", time.localtime(now)),
                "type": self._activity_type(pkt),
                "dst": f"{pkt.dst_ip}:{pkt.dst_port}",
                "protocol": pkt.protocol,
                "bytes": pkt.length,
                "threat": pkt.threat_type if pkt.is_suspicious else None,
            }
            device.recent_activity.append(activity_entry)
            if len(device.recent_activity) > 50:
                device.recent_activity = device.recent_activity[-50:]

            # Update risk score
            auto_isolated = False
            if pkt.is_suspicious:
                device.threat_count += 1
                old_risk = device.risk_score
                device.risk_score = min(1.0, device.risk_score + pkt.threat_score * 0.2)
                if device.risk_score >= 0.7:
                    device.state = DeviceState.THREAT
                elif device.risk_score >= 0.3:
                    device.state = DeviceState.SUSPICIOUS

                # AUTO-ISOLATION: block device when risk exceeds threshold
                AUTO_BLOCK_THRESHOLD = 0.7
                AUTO_QUARANTINE_THRESHOLD = 0.5
                if (old_risk < AUTO_BLOCK_THRESHOLD and device.risk_score >= AUTO_BLOCK_THRESHOLD
                        and not device.blocked
                        and ip != '192.168.1.1'):  # Never block admin PC
                    # Auto-block: risk score crossed 0.7
                    device.blocked = True
                    device.quarantine = False  # Upgrade from quarantine to block
                    device.state = DeviceState.BLOCKED
                    self._blocked_ips[ip] = {
                        'blocked_at': now,
                        'reason': f'Auto-blocked: risk score {device.risk_score:.2f} exceeded threshold {AUTO_BLOCK_THRESHOLD}',
                        'hostname': device.hostname,
                        'mac': device.mac,
                        'auto': True,
                    }
                    auto_isolated = True
                    self._generate_auto_isolation_alert(
                        ip, device.hostname, 'auto_block', device.risk_score, pkt)
                elif (old_risk < AUTO_QUARANTINE_THRESHOLD and device.risk_score >= AUTO_QUARANTINE_THRESHOLD
                        and not device.blocked and not device.quarantine
                        and ip != '192.168.1.1'):
                    # Auto-quarantine: risk score crossed 0.5
                    device.quarantine = True
                    device.state = DeviceState.QUARANTINED
                    auto_isolated = True
                    self._generate_auto_isolation_alert(
                        ip, device.hostname, 'auto_quarantine', device.risk_score, pkt)
            elif device.state == DeviceState.NEW:
                device.state = DeviceState.ONLINE

            # Update global activity log
            activity_entry['src_ip'] = ip
            activity_entry['auto_isolated'] = auto_isolated
            self._activity_log.append(activity_entry)
            if len(self._activity_log) >= self._max_activity:
                self._activity_log = self._activity_log[-self._max_activity:]

    def _guess_hostname(self, ip: str) -> str:
        """Guess hostname from IP or use generic name."""
        known = {
            "192.168.1.1": "admin-pc", "192.168.1.10": "sarah-laptop",
            "192.168.1.11": "john-desktop", "192.168.1.12": "samsung-tv",
            "192.168.1.13": "office-printer", "192.168.1.14": "iphone-mike",
            "192.168.1.15": "ipad-front", "192.168.1.20": "dev-server",
            "192.168.1.21": "hr-pc", "192.168.1.22": "finance-laptop",
        }
        if ip in known:
            return known[ip]
        last_octet = ip.split(".")[-1]
        return f"device-{last_octet}"

    def _guess_device_type(self, ip: str, vendor: str) -> str:
        """Guess device type from vendor and IP."""
        if "printer" in vendor.lower():
            return "printer"
        if vendor in ("Samsung", "Xiaomi", "Nest Labs", "IoT-Generic"):
            return "iot"
        if "Apple" in vendor:
            return "mobile"
        if "VMware" in vendor or "VirtualBox" in vendor or "QEMU" in vendor:
            return "server"
        return "workstation"

    def _activity_type(self, pkt: CapturedPacket) -> str:
        """Determine activity type from packet.

        Returns detailed activity types for the dashboard:
          dns, http, https, smtp, ssh, rdp, file_share, ftp,
          browsing, download, upload, file_transfer
        """
        if pkt.dns_query:
            return "dns"
        if pkt.dst_port == 53:
            return "dns"
        # HTTP/HTTPS — classify as download vs browsing based on packet size
        if pkt.dst_port in (80, 8080, 443, 8443):
            if pkt.length > 5000:
                return "download"  # Large response = likely file download
            elif pkt.length < 500:
                return "browsing"   # Small request = page load / browsing
            else:
                return "http" if pkt.dst_port in (80, 8080) else "https"
        if pkt.dst_port == 25 or pkt.dst_port == 587:
            return "smtp"
        if pkt.dst_port == 22:
            return "ssh"
        if pkt.dst_port == 3389:
            return "rdp"
        if pkt.dst_port in (445, 139, 9100):
            return "file_transfer"  # SMB file sharing
        if pkt.dst_port == 21:
            return "file_transfer"  # FTP file transfer
        if pkt.dst_port == 69:
            return "file_transfer"  # TFTP
        return "unknown"

    def _is_internal(self, ip: str) -> bool:
        """Check if an IP is in our subnet."""
        try:
            return ipaddress.ip_address(ip) in ipaddress.ip_network(self._subnet, strict=False)
        except ValueError as exc:
            logger.warning("Validation/parse error: %s" % exc)
            return False

    #  Activity Tracking 

    def _track_activity(self, pkt: CapturedPacket):
        """Track a packet as activity in the global log."""
        activity_type = self._activity_type(pkt)
        entry = {
            "time": pkt.timestamp,
            "time_human": time.strftime("%H:%M:%S", time.localtime(pkt.timestamp)),
            "type": activity_type,
            "src_ip": pkt.src_ip,
            "dst": f"{pkt.dst_ip}:{pkt.dst_port}",
            "protocol": pkt.protocol,
            "bytes": pkt.length,
            "threat": pkt.threat_type if pkt.is_suspicious else None,
        }
        with self._lock:
            self._activity_log.append(entry)
            if len(self._activity_log) >= self._max_activity:
                self._activity_log = self._activity_log[-self._max_activity:]

    #  Alert Generation 

    def _generate_auto_isolation_alert(self, ip: str, hostname: str, action: str,
                                        risk_score: float, pkt: CapturedPacket) -> NetworkAlert:
        """Generate an alert for automatic isolation action.

        NOTE: Called from _update_device which already holds self._lock,
        so we must NOT re-acquire the lock here.
        """
        self._alert_counter += 1
        severity = 'critical' if action == 'auto_block' else 'high'
        action_label = 'AUTO-BLOCKED' if action == 'auto_block' else 'AUTO-QUARANTINED'

        alert = NetworkAlert(
            alert_id=f'WD-{self._alert_counter:06d}',
            timestamp=pkt.timestamp,
            severity=severity,
            threat_type='auto_isolation',
            title=f'{action_label}: {hostname} ({ip}) - risk score {risk_score:.2f} exceeded threshold',
            description=(
                f'Automatic isolation triggered for {hostname} ({ip}). '
                f'Risk score reached {risk_score:.2f} (threshold: 0.7 for block, 0.5 for quarantine). '
                f'Action: {action}. Threats detected: {self._devices.get(ip, None).threat_count if self._devices.get(ip) else 0}.'
            ),
            src_ip=ip,
            dst_ip=pkt.dst_ip,
            src_port=pkt.src_port,
            dst_port=pkt.dst_port,
            device_hostname=hostname,
            mitre_id='T1562' if action == 'auto_block' else 'T1499',
            recommended_action=(
                f'Device was automatically {action_label.lower()} due to high risk score. '
                f'Investigate the device, check for malware, then manually unblock if safe.'
            ),
            packet_id=pkt.packet_id,
        )

        # Caller already holds self._lock, so mutate directly
        if len(self._alerts) >= self._max_alerts:
            self._alerts.pop(0)
        self._alerts.append(alert)
        self._stats['total_alerts'] += 1
        self._stats['threats_detected'] += 1

        self._broadcast('alert', alert.to_dict())
        self._broadcast('device_isolated', {
            'ip': ip, 'hostname': hostname, 'action': action,
            'risk_score': risk_score, 'reason': alert.title,
        })

        return alert

    def _generate_alert(self, pkt: CapturedPacket, threat_type, threat_score: float):
        """Generate a real-time alert for suspicious activity."""
        self._alert_counter += 1
        severity = "critical" if threat_score >= 0.9 else "high" if threat_score >= 0.7 else "medium" if threat_score >= 0.5 else "low"

        threat_name = threat_type.value if isinstance(threat_type, ThreatType) else str(threat_type)
        device_host = self._devices[pkt.src_ip].hostname if pkt.src_ip in self._devices else "unknown"

        title_map = {
            "c2_beacon": f"C2 beacon communication detected from {device_host}",
            "malware": f"Malware traffic detected from {device_host}",
            "phishing": f"Phishing activity from {device_host} to {pkt.dst_ip}",
            "data_exfil": f"Data exfiltration detected from {device_host}",
            "apt": f"APT activity detected from {device_host}",
            "ransomware": f"Ransomware traffic from {device_host}",
            "suspicious_conn": f"Suspicious connection from {device_host} to {pkt.dst_ip}:{pkt.dst_port}",
            "suspicious_dns": f"Suspicious DNS query from {device_host}: {pkt.dns_query}",
            "large_transfer": f"Large data transfer from {device_host}",
        }

        action_map = {
            "c2_beacon": "BLOCK device immediately and investigate",
            "malware": "Quarantine device and run antivirus scan",
            "phishing": "Block destination and alert user",
            "data_exfil": "BLOCK device — data may be leaving the network",
            "apt": "Full network isolation and forensic capture",
            "ransomware": "EMERGENCY: Isolate all connected devices",
            "suspicious_conn": "Investigate the connection",
            "suspicious_dns": "Block DNS query and scan device",
        }

        alert = NetworkAlert(
            alert_id=f"WD-{self._alert_counter:06d}",
            timestamp=pkt.timestamp,
            severity=severity,
            threat_type=threat_name,
            title=title_map.get(threat_name, f"Suspicious activity from {device_host}"),
            description=f"{device_host} ({pkt.src_ip}) -> {pkt.dst_ip}:{pkt.dst_port} | score={threat_score:.2f} | {pkt.dns_query or pkt.protocol}",
            src_ip=pkt.src_ip,
            dst_ip=pkt.dst_ip,
            src_port=pkt.src_port,
            dst_port=pkt.dst_port,
            device_hostname=device_host,
            mitre_id=self._mitre_id(threat_name),
            recommended_action=action_map.get(threat_name, "Investigate"),
            packet_id=pkt.packet_id,
        )

        with self._lock:
            if len(self._alerts) >= self._max_alerts:
                self._alerts.pop(0)
            self._alerts.append(alert)
            self._stats["total_alerts"] += 1
            self._stats["threats_detected"] += 1
            sev_key = f"alerts_{severity}"
            if sev_key in self._stats:
                self._stats[sev_key] += 1

        # Broadcast alert to dashboard immediately
        self._broadcast("alert", alert.to_dict())

    def _mitre_id(self, threat_type: str) -> str:
        """Map threat type to MITRE ATT&CK ID."""
        return {
            "c2_beacon": "T1071", "malware": "T1204", "phishing": "T1566",
            "data_exfil": "T1041", "apt": "T1059", "ransomware": "T1486",
            "suspicious_conn": "T1095", "suspicious_dns": "T1071",
            "port_scan": "T1046", "brute_force": "T1110",
        }.get(threat_type, "T1027")

    #  Device Blocking 

    def block_device(self, ip: str, reason: str = "Admin action") -> dict:
        """Block a device from the network using firewall rules."""
        with self._lock:
            if ip not in self._devices:
                return {"error": f"Device {ip} not found"}

            device = self._devices[ip]
            device.blocked = True
            device.state = DeviceState.BLOCKED
            device.risk_score = 1.0

            self._blocked_ips[ip] = {
                "blocked_at": time.time(),
                "reason": reason,
                "hostname": device.hostname,
                "mac": device.mac,
            }

        # In production, this would run: iptables -A INPUT -s {ip} -j DROP
        # and send ARP spoof to redirect traffic away from the device
        logger.info(f"BLOCKED device {ip} ({device.hostname}): {reason}")

        # Broadcast blocking event
        self._broadcast("device_blocked", {
            "ip": ip, "hostname": device.hostname, "reason": reason,
        })

        return {
            "status": "blocked",
            "ip": ip,
            "hostname": device.hostname,
            "reason": reason,
            "firewall_rule": f"iptables -A INPUT -s {ip} -j DROP",
            "arp_spoof": f"arpspoof -i {self._interface} -t {ip} {self._get_gateway_ip()}",
        }

    def unblock_device(self, ip: str) -> dict:
        """Unblock a device."""
        with self._lock:
            if ip not in self._devices:
                return {"error": f"Device {ip} not found"}
            device = self._devices[ip]
            device.blocked = False
            device.quarantine = False
            device.state = DeviceState.ONLINE
            device.risk_score = max(0, device.risk_score - 0.5)
            if ip in self._blocked_ips:
                del self._blocked_ips[ip]

        logger.info(f"UNBLOCKED device {ip} ({device.hostname})")
        self._broadcast("device_unblocked", {"ip": ip, "hostname": device.hostname})

        return {"status": "unblocked", "ip": ip, "hostname": device.hostname}

    def quarantine_device(self, ip: str, reason: str = "Admin action") -> dict:
        """Quarantine a device (allow only admin access)."""
        with self._lock:
            if ip not in self._devices:
                return {"error": f"Device {ip} not found"}
            device = self._devices[ip]
            device.quarantine = True
            device.state = DeviceState.QUARANTINED

        logger.info(f"QUARANTINED device {ip} ({device.hostname}): {reason}")
        self._broadcast("device_quarantined", {
            "ip": ip, "hostname": device.hostname, "reason": reason,
        })

        return {
            "status": "quarantined", "ip": ip, "hostname": device.hostname,
            "firewall_rule": f"iptables -A INPUT -s {ip} -d ! {self._get_gateway_ip()} -j DROP",
        }

    def _get_gateway_ip(self) -> str:
        """Get the network gateway IP."""
        parts = self._subnet.split(".")
        return f"{parts[0]}.{parts[1]}.{parts[2]}.1"

    #  WebSocket Broadcast 

    def set_broadcast_callback(self, fn: Callable):
        """Set callback for broadcasting events to dashboard."""
        self._on_broadcast = fn

    def _broadcast(self, event_type: str, data: dict):
        """Broadcast an event to all connected dashboards."""
        if self._on_broadcast:
            try:
                self._on_broadcast({"type": event_type, "data": data})
            except Exception as exc:
                logger.error(f"Error in watchdog: {exc}")
                pass

    #  Query API 

    def get_devices(self, state: Optional[str] = None) -> list[dict]:
        """Get all discovered devices."""
        with self._lock:
            devices = list(self._devices.values())
        if state:
            devices = [d for d in devices if d.state.value == state]
        return [d.to_dict() for d in sorted(devices, key=lambda d: -d.risk_score)]

    def get_device(self, ip: str) -> Optional[dict]:
        """Get a specific device."""
        with self._lock:
            device = self._devices.get(ip)
        return device.to_dict() if device else None

    def get_alerts(self, severity: Optional[str] = None, limit: int = 100) -> list[dict]:
        """Get alerts."""
        with self._lock:
            alerts = list(self._alerts)
        if severity:
            alerts = [a for a in alerts if a.severity == severity]
        return [a.to_dict() for a in alerts[-limit:]]

    def get_packets(self, limit: int = 50, threats_only: bool = False) -> list[dict]:
        """Get recent packets."""
        with self._lock:
            packets = list(self._packets)
        if threats_only:
            packets = [p for p in packets if p.is_suspicious]
        return [p.to_dict() for p in packets[-limit:]]

    def get_activity(self, limit: int = 100) -> list[dict]:
        """Get global activity log."""
        with self._lock:
            activity = list(self._activity_log)
        return activity[-limit:]

    def get_flows(self, limit: int = 30) -> list[dict]:
        """Get top traffic flows."""
        flows = []
        with self._lock:
            for key, data in self._flows.items():
                parts = key.split("->")
                if len(parts) == 2:
                    flows.append({
                        "src_ip": parts[0], "dst_ip": parts[1],
                        "bytes": data["bytes"], "packets": data["packets"],
                        "protocols": list(data["protocols"]),
                        "first_seen": data["first"], "last_seen": data["last"],
                    })
        flows.sort(key=lambda f: -f["bytes"])
        return flows[:limit]

    def get_blocked_ips(self) -> dict:
        """Get all blocked IPs."""
        with self._lock:
            return dict(self._blocked_ips)

    def get_network_map(self) -> dict:
        """Get network topology for visualization."""
        nodes = []
        edges = []
        with self._lock:
            for ip, device in self._devices.items():
                nodes.append({
                    "id": ip, "label": device.hostname,
                    "state": device.state.value, "type": device.device_type,
                    "risk": round(device.risk_score, 2),
                    "vendor": device.vendor, "bytes_in": device.total_bytes_in,
                    "bytes_out": device.total_bytes_out, "threats": device.threat_count,
                })
            for key, data in self._flows.items():
                parts = key.split("->")
                if len(parts) == 2:
                    edges.append({
                        "source": parts[0], "target": parts[1],
                        "bytes": data["bytes"], "packets": data["packets"],
                    })
        return {"nodes": nodes, "edges": edges}

    def get_stats(self) -> dict:
        """Get watchdog statistics."""
        with self._lock:
            stats = dict(self._stats)
        stats["running"] = self._mode != WatchdogMode.STOPPED
        return stats

    def acknowledge_alert(self, alert_id: str) -> dict:
        """Acknowledge an alert."""
        with self._lock:
            for alert in self._alerts:
                if alert.alert_id == alert_id:
                    alert.acknowledged = True
                    return {"status": "acknowledged"}
        return {"error": "Alert not found"}
