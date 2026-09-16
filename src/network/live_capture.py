"""Real-Time Packet Capture Engine — captures live network traffic.

Uses Scapy to sniff packets from a network interface, records every
send/receive event with full timestamps and headers, and feeds each
packet through the attack pipeline for instant threat classification.

This is what makes SOC with AI fundamentally different from SIEM/Wireshark/Nmap:
it doesn't just analyze logs — it captures real packets off the wire.

Modes:
  - Live capture: sniffs from a network interface (requires Scapy + privileges)
  - PCAP replay: reads from a .pcap file
  - Demo mode: generates synthetic packets (fallback when capture unavailable)

Every captured packet flows through:
  Packet Capture -> Deep Packet Inspection -> AI Classification -> Auto-Response
"""

from __future__ import annotations

import os
import struct
import sys
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional
import logging

logger = logging.getLogger(__name__)


class CaptureMode(str, Enum):
    LIVE = "live"
    PCAP = "pcap"
    DEMO = "demo"
    STOPPED = "stopped"


@dataclass
class CapturedPacket:
    """A single captured network packet with full metadata."""
    packet_id: int
    timestamp: float
    timestamp_human: str
    # Network layer
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    # Link layer
    eth_type: str = ""
    src_mac: str = ""
    dst_mac: str = ""
    # Packet data
    length: int = 0
    payload_preview: str = ""
    payload_hex: str = ""
    # TCP flags
    tcp_flags: str = ""
    tcp_seq: int = 0
    tcp_ack: int = 0
    # TTL and other IP fields
    ttl: int = 0
    ip_id: int = 0
    # DNS
    dns_query: str = ""
    dns_type: str = ""
    # HTTP
    http_method: str = ""
    http_host: str = ""
    http_uri: str = ""
    http_status: str = ""
    # TLS
    tls_sni: str = ""
    tls_version: str = ""
    # AI classification (filled after pipeline processing)
    threat_category: str = ""
    threat_score: float = 0.0
    confidence: float = 0.0
    is_threat: bool = False
    classification_reasons: list = field(default_factory=list)
    response_actions: list = field(default_factory=list)
    # Capture metadata
    capture_interface: str = ""
    capture_mode: str = ""

    def to_dict(self) -> dict:
        return {
            "packet_id": self.packet_id,
            "timestamp": self.timestamp,
            "time_human": self.timestamp_human,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "protocol": self.protocol,
            "eth_type": self.eth_type,
            "src_mac": self.src_mac,
            "dst_mac": self.dst_mac,
            "length": self.length,
            "payload_preview": self.payload_preview[:200],
            "payload_hex": self.payload_hex[:100],
            "tcp_flags": self.tcp_flags,
            "tcp_seq": self.tcp_seq,
            "tcp_ack": self.tcp_ack,
            "ttl": self.ttl,
            "dns_query": self.dns_query,
            "dns_type": self.dns_type,
            "http_method": self.http_method,
            "http_host": self.http_host,
            "http_uri": self.http_uri,
            "http_status": self.http_status,
            "tls_sni": self.tls_sni,
            "tls_version": self.tls_version,
            "threat_category": self.threat_category,
            "threat_score": round(self.threat_score, 3),
            "confidence": round(self.confidence, 3),
            "is_threat": self.is_threat,
            "classification_reasons": self.classification_reasons,
            "response_actions": self.response_actions,
            "capture_interface": self.capture_interface,
            "capture_mode": self.capture_mode,
        }


class LivePacketCapture:
    """Real-time network packet capture engine.

    Captures packets from a live interface, a PCAP file, or generates
    demo traffic. Each packet is:
      1. Parsed into a CapturedPacket with full metadata
      2. Stored in a bounded ring buffer
      3. Fed through the attack pipeline for AI classification
      4. Broadcast via WebSocket to connected dashboard clients
    """

    MAX_BUFFER = 10_000
    MAX_CAPTURE_PACKETS = 100_000  # Stop after this many to prevent OOM

    def __init__(self):
        self._mode = CaptureMode.STOPPED
        self._packets: deque[CapturedPacket] = deque(maxlen=self.MAX_BUFFER)
        self._threats: deque[CapturedPacket] = deque(maxlen=self.MAX_BUFFER)
        self._counter = 0
        self._thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()
        self._lock = threading.Lock()
        self._interface: Optional[str] = None
        self._pcap_path: Optional[str] = None
        self._capture_start: float = 0
        self._stats = {
            "total_captured": 0,
            "total_threats": 0,
            "packets_per_second": 0.0,
            "bytes_captured": 0,
            "protocols": {},
            "start_time": 0,
            "interface": "",
            "mode": "stopped",
        }
        # Callback for real-time threat notification
        self._on_threat_callback = None
        # WebSocket broadcast callback
        self._on_packet_callback = None

    def start_live_capture(self, interface: Optional[str] = None, bpf_filter: Optional[str] = None) -> dict:
        """Start live packet capture from a network interface.

        Args:
            interface: Network interface name (e.g., 'eth0', 'Wi-Fi')
                      If None, auto-detects the default interface.
            bpf_filter: Berkeley Packet Filter expression
                       (e.g., 'tcp port 80', 'not port 22')

        Returns:
            dict with status and interface information
        """
        if self._mode == CaptureMode.LIVE and self._thread and self._thread.is_alive():
            return {"status": "already_running", "interface": self._interface}

        try:
            from scapy.all import sniff, get_if_list, conf
        except ImportError as exc:
            logger.debug("Optional dependency not available: %s" % exc)
            return {"status": "error", "error": "Scapy not installed. Run: pip install scapy"}

        # Auto-detect interface
        if not interface:
            try:
                interface = conf.iface
            except Exception as exc:
                logger.error(f"Error in live_capture: {exc}")
                interfaces = get_if_list()
                interface = interfaces[0] if interfaces else None

        if not interface:
            return {"status": "error", "error": "No network interface found"}

        self._stop_event.clear()
        self._interface = interface
        self._capture_start = time.time()
        self._mode = CaptureMode.LIVE
        self._stats["interface"] = interface
        self._stats["mode"] = "live"
        self._stats["start_time"] = self._capture_start

        def _capture_thread():
            try:
                from scapy.all import sniff as scapy_sniff

                def _process_packet(pkt):
                    if self._stop_event.is_set():
                        return False  # Stop sniffing
                    captured = self._parse_scapy_packet(pkt)
                    if captured:
                        self._store_packet(captured)
                    return None

                scapy_sniff(
                    iface=interface,
                    filter=bpf_filter,
                    prn=_process_packet,
                    store=False,
                    stop_filter=lambda _: self._stop_event.is_set(),
                )
            except PermissionError as exc:
                logger.warning("File/permission error: %s" % exc)
                self._mode = CaptureMode.STOPPED
                self._stats["mode"] = "error_permission"
            except Exception as e:
                logger.error("Unexpected error: %s" % e)
                self._mode = CaptureMode.STOPPED
                self._stats["mode"] = f"error: {str(e)[:50]}"

        self._thread = threading.Thread(target=_capture_thread, daemon=True, name="live-capture")
        self._thread.start()

        return {
            "status": "started",
            "interface": interface,
            "bpf_filter": bpf_filter,
            "mode": "live",
        }

    def start_pcap_capture(self, pcap_path: str) -> dict:
        """Replay packets from a PCAP file through the pipeline."""
        if not os.path.exists(pcap_path):
            return {"status": "error", "error": f"File not found: {pcap_path}"}

        self._stop_event.clear()
        self._pcap_path = pcap_path
        self._capture_start = time.time()
        self._mode = CaptureMode.PCAP
        self._stats["interface"] = pcap_path
        self._stats["mode"] = "pcap"
        self._stats["start_time"] = self._capture_start

        def _pcap_thread():
            try:
                from scapy.all import rdpcap
                packets = rdpcap(pcap_path)
                total = len(packets)
                for i, pkt in enumerate(packets):
                    if self._stop_event.is_set():
                        break
                    captured = self._parse_scapy_packet(pkt)
                    if captured:
                        self._store_packet(captured)
                    # Throttle to simulate real-time playback
                    if i < total - 1:
                        time.sleep(0.001)  # 1ms between packets
            except Exception as e:
                logger.error("Unexpected error: %s" % e)
                self._stats["mode"] = f"pcap_error: {str(e)[:50]}"

        self._thread = threading.Thread(target=_pcap_thread, daemon=True, name="pcap-replay")
        self._thread.start()

        file_size = os.path.getsize(pcap_path)
        return {
            "status": "started",
            "pcap_path": pcap_path,
            "file_size_bytes": file_size,
            "mode": "pcap",
        }

    def start_demo_capture(self, count: int = 200, interval: float = 0.05) -> dict:
        """Generate synthetic packets for testing/demo when live capture isn't available."""
        self._stop_event.clear()
        self._capture_start = time.time()
        self._mode = CaptureMode.DEMO
        self._stats["mode"] = "demo"
        self._stats["start_time"] = self._capture_start

        def _demo_thread():
            import random
            malicious_ips = ["185.220.101.1", "203.0.113.45", "91.215.85.142", "45.33.32.156"]
            internal_ips = [f"10.0.{random.randint(1,5)}.{random.randint(1,254)}" for _ in range(10)]
            external_ips = ["8.8.8.8", "1.1.1.1", "142.250.80.46", "151.101.1.140"]
            ports = [80, 443, 22, 53, 8080, 8443, 4444, 5555, 6666, 3389]
            protocols = ["TCP", "TCP", "TCP", "UDP", "TCP", "TCP"]

            for i in range(count):
                if self._stop_event.is_set():
                    break

                is_malicious = random.random() < 0.2
                src_ip = random.choice(malicious_ips if is_malicious else internal_ips)
                dst_ip = random.choice(internal_ips if is_malicious else external_ips)
                dst_port = random.choice(ports)
                protocol = random.choice(protocols)
                length = random.randint(60, 1500)

                # Generate realistic payload previews
                payload = b""
                if dst_port == 4444 or dst_port == 5555:
                    payload = b"POST /gate.php HTTP/1.1\r\nHost: c2.evil.com\r\n\r\nPOST /beacon"
                elif dst_port == 80 and is_malicious:
                    payload = b"GET /admin/shell.php?cmd=whoami HTTP/1.1"
                elif dst_port == 443 and is_malicious:
                    payload = b"\x16\x03\x01\x00 TLS ClientHello"
                elif dst_port == 53:
                    payload = b"DNS query: malware-c2.evil.com"
                elif dst_port == 22:
                    payload = b"SSH-2.0-OpenSSH_8.9"
                else:
                    payload = f"HTTP/1.1 200 OK\r\nContent-Length: {length}\r\n".encode()

                packet = CapturedPacket(
                    packet_id=self._counter + 1,
                    timestamp=time.time(),
                    timestamp_human=time.strftime("%H:%M:%S", time.gmtime()),
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    src_port=random.randint(40000, 65535),
                    dst_port=dst_port,
                    protocol=protocol,
                    length=length,
                    payload_preview=payload.decode("utf-8", errors="replace")[:200],
                    payload_hex=payload[:50].hex(),
                    tcp_flags=self._random_tcp_flags(),
                    ttl=random.randint(32, 128),
                    capture_mode="demo",
                )

                # DNS extraction
                if dst_port == 53:
                    packet.dns_query = "malware-c2.evil.com" if is_malicious else "google.com"
                    packet.dns_type = "A"

                # HTTP extraction
                if dst_port in (80, 8080):
                    packet.http_method = "GET" if not is_malicious else "POST"
                    packet.http_host = "evil.com" if is_malicious else "example.com"
                    packet.http_uri = "/admin/shell.php" if is_malicious else "/index.html"

                # TLS extraction
                if dst_port == 443:
                    packet.tls_sni = "evil-c2.com" if is_malicious else "google.com"
                    packet.tls_version = "TLS 1.3"

                self._store_packet(packet)
                time.sleep(interval)

        self._thread = threading.Thread(target=_demo_thread, daemon=True, name="demo-capture")
        self._thread.start()

        return {
            "status": "started",
            "count": count,
            "interval": interval,
            "mode": "demo",
        }

    def stop(self) -> dict:
        """Stop packet capture."""
        was_running = self._thread and self._thread.is_alive()
        self._stop_event.set()
        self._mode = CaptureMode.STOPPED
        self._stats["mode"] = "stopped"

        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=5)

        return {
            "status": "stopped",
            "was_running": was_running,
            "total_captured": self._stats["total_captured"],
            "total_threats": self._stats["total_threats"],
        }

    def get_live_feed(self, limit: int = 50, threats_only: bool = False) -> list[dict]:
        """Get recent captured packets."""
        source = self._threats if threats_only else self._packets
        packets = list(source)
        return [p.to_dict() for p in packets[-limit:]]

    def get_packet_detail(self, packet_id: int) -> Optional[dict]:
        """Get full details for a specific packet."""
        for p in self._packets:
            if p.packet_id == packet_id:
                return p.to_dict()
        return None

    def get_capture_status(self) -> dict:
        """Get current capture status and statistics."""
        uptime = time.time() - self._capture_start if self._capture_start else 0
        pps = self._stats["total_captured"] / max(uptime, 1)

        return {
            "mode": self._mode.value,
            "is_running": self._thread is not None and self._thread.is_alive(),
            "interface": self._interface or self._pcap_path or "",
            "total_captured": self._stats["total_captured"],
            "total_threats": self._stats["total_threats"],
            "threat_rate": round(
                self._stats["total_threats"] / max(self._stats["total_captured"], 1) * 100, 1
            ),
            "packets_per_second": round(pps, 1),
            "bytes_captured": self._stats["bytes_captured"],
            "uptime_seconds": round(uptime, 1),
            "protocols": dict(self._stats["protocols"]),
            "buffer_size": len(self._packets),
            "rate_limit": self._get_rate_limit_status(),
        }

    def _get_rate_limit_status(self) -> dict:
        """Get current rate limiter status."""
        try:
            from src.network.rate_limiter import capture_rate_limiter
            return {
                "config": capture_rate_limiter.config.to_dict(),
                "stats": capture_rate_limiter.stats.to_dict(),
            }
        except Exception as exc:
            logger.error(f"Error in live_capture: {exc}")
            return {"config": {}, "stats": {}}

    def set_on_threat(self, callback):
        """Set callback for real-time threat notifications."""
        self._on_threat_callback = callback

    def set_on_packet(self, callback):
        """Set callback for real-time packet broadcast."""
        self._on_packet_callback = callback

    #  Internal Methods 

    def _store_packet(self, packet: CapturedPacket):
        """Store a packet and optionally classify it through the pipeline.

        Rate-limited: if the CaptureRateLimiter rejects the packet,
        it is dropped immediately without classification.
        """
        #  Rate limiting check 
        try:
            from src.network.rate_limiter import capture_rate_limiter
            if not capture_rate_limiter.should_allow(packet.length):
                return  # Packet dropped by rate limiter
        except Exception as exc:
            logger.error(f"Error in live_capture: {exc}")
            pass  # If rate limiter unavailable, allow all

        with self._lock:
            self._counter += 1
            packet.packet_id = self._counter
            self._packets.append(packet)
            self._stats["total_captured"] += 1
            self._stats["bytes_captured"] += packet.length

            # Track protocols
            proto = packet.protocol
            self._stats["protocols"][proto] = self._stats["protocols"].get(proto, 0) + 1

            # Broadcast packet via WebSocket
            if self._on_packet_callback:
                try:
                    self._on_packet_callback(packet.to_dict())
                except Exception as exc:
                    logger.error(f"Error in live_capture: {exc}")
                    pass

        # Classify through pipeline (outside lock to avoid blocking)
        try:
            from src.network.pipeline import attack_pipeline
            pipeline_event = attack_pipeline.process_packet(
                src_ip=packet.src_ip,
                dst_ip=packet.dst_ip,
                src_port=packet.src_port,
                dst_port=packet.dst_port,
                protocol=packet.protocol,
                length=packet.length,
                payload=packet.payload_preview.encode("utf-8", errors="replace"),
            )

            # Update packet with classification
            packet.threat_category = pipeline_event.threat_category
            packet.threat_score = pipeline_event.threat_score
            packet.confidence = pipeline_event.confidence
            packet.is_threat = pipeline_event.threat_category != "normal"
            packet.classification_reasons = pipeline_event.classification_reasons
            packet.response_actions = pipeline_event.response_actions

            if packet.is_threat:
                with self._lock:
                    self._threats.append(packet)
                    self._stats["total_threats"] += 1

                # Notify via callback
                if self._on_threat_callback:
                    try:
                        self._on_threat_callback(packet.to_dict())
                    except Exception as exc:
                        logger.error(f"Error in live_capture: {exc}")
                        pass

                # Feed into heatmap + forensics
                try:
                    from src.network.heatmap import threat_heatmap
                    from src.network.forensics import network_forensics
                    threat_heatmap.record_event(packet.to_dict())
                    network_forensics.record_packet(packet.to_dict())
                except Exception as exc:
                    logger.error(f"Error in live_capture: {exc}")
                    pass

        except Exception as exc:
            logger.error(f"Error in live_capture: {exc}")
            pass  # Don't let pipeline errors stop capture

    def _parse_scapy_packet(self, pkt) -> Optional[CapturedPacket]:
        """Parse a Scapy packet into a CapturedPacket."""
        try:
            import time as _time

            # IP layer
            if not pkt.haslayer("IP"):
                return None

            ip = pkt["IP"]
            src_ip = ip.src
            dst_ip = ip.dst
            ttl = ip.ttl
            ip_id = ip.id
            protocol_num = ip.proto

            # Protocol name
            proto_map = {6: "TCP", 17: "UDP", 1: "ICMP"}
            protocol = proto_map.get(protocol_num, f"PROTO-{protocol_num}")

            # Transport layer
            src_port = 0
            dst_port = 0
            tcp_flags = ""
            tcp_seq = 0
            tcp_ack = 0

            if pkt.haslayer("TCP"):
                tcp = pkt["TCP"]
                src_port = tcp.sport
                dst_port = tcp.dport
                tcp_flags = str(tcp.flags)
                tcp_seq = tcp.seq
                tcp_ack = tcp.ack
                protocol = "TCP"
            elif pkt.haslayer("UDP"):
                udp = pkt["UDP"]
                src_port = udp.sport
                dst_port = udp.dport
                protocol = "UDP"

            # Length
            length = len(pkt)

            # Payload
            payload = bytes(pkt.payload) if pkt.payload else b""
            payload_preview = payload[:200].decode("utf-8", errors="replace")
            payload_hex = payload[:50].hex()

            # Ethernet
            eth_type = ""
            src_mac = ""
            dst_mac = ""
            if pkt.haslayer("Ether"):
                eth = pkt["Ether"]
                eth_type = hex(eth.type)
                src_mac = eth.src
                dst_mac = eth.dst

            # DNS
            dns_query = ""
            dns_type = ""
            if pkt.haslayer("DNS"):
                dns = pkt["DNS"]
                if dns.qr == 0 and dns.qd:  # Query
                    dns_query = dns.qd.qname.decode("utf-8", errors="replace").rstrip(".")
                    dns_type = {1: "A", 28: "AAAA", 5: "CNAME", 15: "MX", 16: "TXT"}.get(
                        dns.qd.qtype, str(dns.qd.qtype)
                    )

            # HTTP
            http_method = ""
            http_host = ""
            http_uri = ""
            http_status = ""
            if pkt.haslayer("Raw"):
                raw = bytes(pkt["Raw"].load)
                try:
                    text = raw.decode("utf-8", errors="replace")
                    for method in ["GET ", "POST ", "PUT ", "DELETE ", "PATCH "]:
                        if text.startswith(method):
                            http_method = method.strip()
                            lines = text.split("\r\n")
                            if lines:
                                parts = lines[0].split(" ")
                                http_uri = parts[1] if len(parts) > 1 else ""
                            for line in lines[1:10]:
                                if line.lower().startswith("host:"):
                                    http_host = line.split(":", 1)[1].strip()
                            break
                    if text.startswith("HTTP/"):
                        parts = text.split(" ")
                        http_status = parts[1] if len(parts) > 1 else ""
                except Exception as exc:
                    logger.error(f"Error in live_capture: {exc}")
                    pass

            # TLS SNI
            tls_sni = ""
            tls_version = ""
            if pkt.haslayer("TLS"):
                try:
                    tls = pkt["TLS"]
                    if hasattr(tls, "server_name"):
                        tls_sni = tls.server_name
                except Exception as exc:
                    logger.error(f"Error in live_capture: {exc}")
                    pass
            # Try extracting SNI from raw payload for TLS ClientHello
            if not tls_sni and dst_port == 443 and payload:
                try:
                    text = payload.decode("utf-8", errors="replace")
                    import re
                    sni_match = re.search(r"([a-z0-9-]+\.[a-z]{2,})", text)
                    if sni_match:
                        tls_sni = sni_match.group(1)
                except Exception as exc:
                    logger.error(f"Error in live_capture: {exc}")
                    pass

            now = time.time()
            return CapturedPacket(
                packet_id=0,  # Will be assigned by _store_packet
                timestamp=now,
                timestamp_human=time.strftime("%H:%M:%S", time.gmtime(now)) + f".{int((now % 1) * 1000):03d}",
                src_ip=src_ip,
                dst_ip=dst_ip,
                src_port=src_port,
                dst_port=dst_port,
                protocol=protocol,
                length=length,
                payload_preview=payload_preview,
                payload_hex=payload_hex,
                eth_type=eth_type,
                src_mac=src_mac,
                dst_mac=dst_mac,
                tcp_flags=tcp_flags,
                tcp_seq=tcp_seq,
                tcp_ack=tcp_ack,
                ttl=ttl,
                ip_id=ip_id,
                dns_query=dns_query,
                dns_type=dns_type,
                http_method=http_method,
                http_host=http_host,
                http_uri=http_uri,
                http_status=http_status,
                tls_sni=tls_sni,
                tls_version=tls_version,
                capture_interface=self._interface or "",
                capture_mode=self._mode.value,
            )
        except Exception as exc:
            logger.error(f"Error in live_capture: {exc}")
            return None

    def _random_tcp_flags(self) -> str:
        """Generate random TCP flags for demo packets."""
        import random
        flag_sets = ["S", "SA", "A", "FA", "PA", "R", "RST", "PSH,ACK", "SYN,ACK"]
        return random.choice(flag_sets)


# Singleton
live_capture = LivePacketCapture()
