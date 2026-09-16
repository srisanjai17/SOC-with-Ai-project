"""
Network Interface Detector — auto-detects all NICs on the system.

Identifies active interfaces by checking:
  1. Interface is UP (link detected)
  2. Has a real IPv4 address (not 169.254.x.x APIPA)
  3. Has traffic flowing (bytes sent + recv > 0)

Returns the primary active interface for packet capture.
"""

import socket
import threading
import time
from dataclasses import dataclass, field
from typing import Optional
import logging

logger = logging.getLogger(__name__)

try:
    import psutil
    HAS_PSUTIL = True
except ImportError as exc:
    logger.debug("Optional dependency not available: %s" % exc)
    HAS_PSUTIL = False


@dataclass
class NetworkInterface:
    """Represents one network interface on the system."""
    name: str
    display_name: str
    is_up: bool
    speed_mbps: int
    ip_address: str
    ip_v6: str
    mac_address: str
    mtu: int
    bytes_sent: int
    bytes_recv: int
    packets_sent: int
    packets_recv: int
    errin: int
    errout: int
    dropin: int
    dropout: int
    is_loopback: bool
    is_primary: bool
    is_capture_ready: bool  # Up + has IP + not loopback

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "display_name": self.display_name,
            "is_up": self.is_up,
            "speed_mbps": self.speed_mbps,
            "ip_address": self.ip_address,
            "ip_v6": self.ip_v6,
            "mac_address": self.mac_address,
            "mtu": self.mtu,
            "bytes_sent": self.bytes_sent,
            "bytes_recv": self.bytes_recv,
            "packets_sent": self.packets_sent,
            "packets_recv": self.packets_recv,
            "errin": self.errin,
            "errout": self.errout,
            "dropin": self.dropin,
            "dropout": self.dropout,
            "is_loopback": self.is_loopback,
            "is_primary": self.is_primary,
            "is_capture_ready": self.is_capture_ready,
            "traffic_mb": round((self.bytes_sent + self.bytes_recv) / 1048576, 2),
        }


class InterfaceDetector:
    """Detects and monitors all network interfaces on the system."""

    def __init__(self):
        self._lock = threading.Lock()
        self._interfaces: list[NetworkInterface] = []
        self._primary: Optional[NetworkInterface] = None
        self._prev_io: dict[str, tuple[int, int]] = {}  # name -> (sent, recv)
        self._prev_time: float = 0
        self._bandwidth: dict[str, float] = {}  # name -> bytes/sec

    def detect_all(self) -> list[NetworkInterface]:
        """Detect all network interfaces and return them sorted by activity."""
        if not HAS_PSUTIL:
            return self._fallback_detect()

        interfaces = []
        addrs = psutil.net_if_addrs()
        stats = psutil.net_if_stats()
        io_counters = psutil.net_io_counters(pernic=True)

        now = time.time()

        for name in addrs:
            s = stats.get(name)
            is_up = s.isup if s else False
            speed = s.speed if s else 0
            mtu = s.mtu if s else 0

            ip4 = ""
            ip6 = ""
            mac = ""
            for addr in addrs[name]:
                if addr.family == socket.AF_INET:
                    ip4 = addr.address
                elif addr.family == socket.AF_INET6 and not addr.address.startswith("fe80"):
                    ip6 = addr.address[:40]
                elif addr.family == psutil.AF_LINK:
                    mac = addr.address

            counters = io_counters.get(name)
            bytes_sent = counters.bytes_sent if counters else 0
            bytes_recv = counters.bytes_recv if counters else 0
            packets_sent = counters.packets_sent if counters else 0
            packets_recv = counters.packets_recv if counters else 0
            errin = counters.errin if counters else 0
            errout = counters.errout if counters else 0
            dropin = counters.dropin if counters else 0
            dropout = counters.dropout if counters else 0

            # Calculate bandwidth from delta
            key = name
            if key in self._prev_io and self._prev_time > 0:
                dt = now - self._prev_time
                if dt > 0:
                    d_sent = bytes_sent - self._prev_io[key][0]
                    d_recv = bytes_recv - self._prev_io[key][1]
                    self._bandwidth[key] = max(0, (d_sent + d_recv) / dt)

            is_loopback = name.lower().startswith("loopback") or ip4 == "127.0.0.1"
            is_apipa = ip4.startswith("169.254.") if ip4 else False
            has_traffic = (bytes_sent + bytes_recv) > 0
            is_capture_ready = is_up and ip4 and not is_loopback and not is_apipa

            iface = NetworkInterface(
                name=name,
                display_name=name,
                is_up=is_up,
                speed_mbps=speed,
                ip_address=ip4,
                ip_v6=ip6,
                mac_address=mac,
                mtu=mtu,
                bytes_sent=bytes_sent,
                bytes_recv=bytes_recv,
                packets_sent=packets_sent,
                packets_recv=packets_recv,
                errin=errin,
                errout=errout,
                dropin=dropin,
                dropout=dropout,
                is_loopback=is_loopback,
                is_primary=False,
                is_capture_ready=is_capture_ready,
            )
            interfaces.append(iface)

            # Store for next delta
            self._prev_io[key] = (bytes_sent, bytes_recv)

        self._prev_time = now

        # Sort: capture-ready first, then by traffic volume
        interfaces.sort(key=lambda x: (
            not x.is_capture_ready,
            -(x.bytes_sent + x.bytes_recv),
        ))

        # Mark primary (first capture-ready interface)
        self._primary = None
        for iface in interfaces:
            if iface.is_capture_ready:
                iface.is_primary = True
                self._primary = iface
                break

        self._interfaces = interfaces
        return interfaces

    def get_primary(self) -> Optional[str]:
        """Get the name of the primary active interface for capture."""
        self.detect_all()
        if self._primary:
            return self._primary.name

        # Fallback: try Scapy
        try:
            from scapy.all import conf
            return str(conf.iface)
        except Exception as exc:
            logger.error(f"Error in interface_detector: {exc}")
            pass

        return None

    def get_primary_info(self) -> Optional[dict]:
        """Get detailed info about the primary interface."""
        self.detect_all()
        if self._primary:
            return self._primary.to_dict()
        return None

    def get_all(self) -> list[dict]:
        """Get all interfaces as dicts."""
        self.detect_all()
        return [iface.to_dict() for iface in self._interfaces]

    def get_bandwidth(self, name: Optional[str] = None) -> dict:
        """Get bandwidth (bytes/sec) for one or all interfaces."""
        self.detect_all()
        if name:
            return {"name": name, "bytes_per_sec": self._bandwidth.get(name, 0)}
        return {n: bps for n, bps in self._bandwidth.items()}

    def get_capture_test(self, interface: str) -> dict:
        """Quick test: can we capture on this interface?"""
        try:
            from scapy.all import sniff, IP
            packets = sniff(iface=interface, count=3, timeout=5)
            ips = set()
            for pkt in packets:
                if pkt.haslayer(IP):
                    ips.add(pkt[IP].src)
                    ips.add(pkt[IP].dst)
            return {
                "status": "success",
                "interface": interface,
                "packets_captured": len(packets),
                "sample_ips": list(ips)[:10],
            }
        except PermissionError as exc:
            logger.warning("File/permission error: %s" % exc)
            return {
                "status": "permission_denied",
                "interface": interface,
                "error": "Run as Administrator/root to capture packets",
                "suggestion": "Use demo mode instead, or run: sudo python start.py",
            }
        except Exception as e:
            logger.error("Unexpected error: %s" % e)
            return {
                "status": "error",
                "interface": interface,
                "error": str(e),
                "suggestion": "Try demo mode or install Npcap (Windows) / libpcap (Linux/Mac)",
            }

    def _fallback_detect(self) -> list[NetworkInterface]:
        """Fallback when psutil is not available."""
        try:
            from scapy.all import get_if_list, conf
            default = str(conf.iface)
            ifaces = get_if_list()
            result = []
            for name in ifaces:
                iface = NetworkInterface(
                    name=name,
                    display_name=name,
                    is_up=True,
                    speed_mbps=0,
                    ip_address="",
                    ip_v6="",
                    mac_address="",
                    mtu=0,
                    bytes_sent=0,
                    bytes_recv=0,
                    packets_sent=0,
                    packets_recv=0,
                    errin=0,
                    errout=0,
                    dropin=0,
                    dropout=0,
                    is_loopback="lo" in name.lower(),
                    is_primary=(name == default),
                    is_capture_ready=(name == default),
                )
                result.append(iface)
            self._interfaces = result
            self._primary = result[0] if result else None
            return result
        except ImportError as exc:
            logger.debug("Optional dependency not available: %s" % exc)
            return []


# Singleton
interface_detector = InterfaceDetector()
