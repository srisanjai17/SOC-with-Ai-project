"""
Network Discovery Engine — Scan and profile all devices on the network.

The admin PC acts as the central brain, continuously scanning the local
subnet to discover every device, profile its activity, and detect anomalies.

Features:
  - Subnet scanning (ICMP ping sweep, ARP scan, TCP port probe)
  - Device fingerprinting (OS detection, open services, MAC vendor)
  - Activity profiling (traffic volume, connections, behavior patterns)
  - Anomaly detection (new devices, unusual traffic, data exfil patterns)
  - Real-time device status tracking
"""
from __future__ import annotations

import time
import socket
import struct
import threading
import logging
import ipaddress
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional
from collections import defaultdict

logger = logging.getLogger(__name__)


class DeviceStatus(str, Enum):
    ONLINE = "online"
    OFFLINE = "offline"
    SUSPICIOUS = "suspicious"
    COMPROMISED = "compromised"
    QUARANTINED = "quarantined"
    BLOCKED = "blocked"


class DeviceType(str, Enum):
    WORKSTATION = "workstation"
    SERVER = "server"
    PRINTER = "printer"
    MOBILE = "mobile"
    IOT = "iot"
    UNKNOWN = "unknown"


class AlertSeverity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


@dataclass
class DeviceActivity:
    """Activity log for a single device."""
    timestamp: float
    activity_type: str    # file_transfer, web_visit, download, dns_query, connection
    description: str
    src_ip: str
    dst_ip: str
    dst_port: int = 0
    protocol: str = ""
    bytes_transferred: int = 0
    is_suspicious: bool = False
    details: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "timestamp": self.timestamp,
            "time_human": time.strftime("%H:%M:%S", time.localtime(self.timestamp)),
            "activity_type": self.activity_type,
            "description": self.description[:200],
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "dst_port": self.dst_port,
            "protocol": self.protocol,
            "bytes_transferred": self.bytes_transferred,
            "is_suspicious": self.is_suspicious,
            "details": self.details,
        }


@dataclass
class NetworkDevice:
    """A discovered device on the network."""
    ip_address: str
    mac_address: str
    hostname: str
    device_type: DeviceType
    status: DeviceStatus
    os_fingerprint: str
    open_ports: list[int]
    vendor: str
    first_seen: float
    last_seen: float
    total_bytes_in: int = 0
    total_bytes_out: int = 0
    connection_count: int = 0
    alert_count: int = 0
    activity_log: list[DeviceActivity] = field(default_factory=list)
    risk_score: float = 0.0
    tags: list[str] = field(default_factory=list)
    isolation_active: bool = False

    def to_dict(self) -> dict:
        return {
            "ip_address": self.ip_address,
            "mac_address": self.mac_address,
            "hostname": self.hostname,
            "device_type": self.device_type.value,
            "status": self.status.value,
            "os_fingerprint": self.os_fingerprint,
            "open_ports": self.open_ports,
            "vendor": self.vendor,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "first_seen_human": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(self.first_seen)),
            "last_seen_human": time.strftime("%H:%M:%S", time.localtime(self.last_seen)),
            "total_bytes_in": self.total_bytes_in,
            "total_bytes_out": self.total_bytes_out,
            "connection_count": self.connection_count,
            "alert_count": self.alert_count,
            "recent_activity": [a.to_dict() for a in self.activity_log[-10:]],
            "risk_score": round(self.risk_score, 3),
            "tags": self.tags,
            "isolation_active": self.isolation_active,
        }


@dataclass
class NetworkAlert:
    """A network-wide alert triggered by the monitoring system."""
    alert_id: str
    timestamp: float
    severity: AlertSeverity
    source_ip: str
    destination_ip: str
    title: str
    description: str
    activity: Optional[DeviceActivity] = None
    mitre_technique: str = ""
    mitre_id: str = ""
    recommended_action: str = ""
    is_acknowledged: bool = False

    def to_dict(self) -> dict:
        return {
            "alert_id": self.alert_id,
            "timestamp": self.timestamp,
            "time_human": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(self.timestamp)),
            "severity": self.severity.value,
            "source_ip": self.source_ip,
            "destination_ip": self.destination_ip,
            "title": self.title,
            "description": self.description,
            "activity": self.activity.to_dict() if self.activity else None,
            "mitre_technique": self.mitre_technique,
            "mitre_id": self.mitre_id,
            "recommended_action": self.recommended_action,
            "is_acknowledged": self.is_acknowledged,
        }


#  MAC Vendor Database (simplified) 

MAC_VENDORS = {
    "00:50:56": "VMware",
    "00:0C:29": "VMware",
    "08:00:27": "VirtualBox",
    "52:54:00": "QEMU/KVM",
    "B8:27:EB": "Raspberry Pi",
    "DC:A6:32": "Raspberry Pi",
    "00:1A:2B": "Apple",
    "3C:22:FB": "Apple",
    "00:1B:63": "Apple",
    "00:1E:C2": "Apple",
    "A4:83:E7": "Apple",
    "F0:18:98": "Apple",
    "FC:FC:EE": "Apple",
    "28:6C:07": "IoT-Generic",
    "18:B4:30": "Nest Labs",
    "EC:FA:BC": "Xiaomi",
    "44:33:4C": "Samsung",
    "5C:CA:1A": "Samsung",
    "B0:BE:76": "TP-Link",
    "60:32:B1": "TP-Link",
    "00:24:D7": "Dell",
    "18:66:DA": "Dell",
    "F8:BC:12": "Dell",
    "00:1E:4F": "Dell",
    "3C:97:0E": "Lenovo",
    "50:EB:F6": "Lenovo",
    "C8:5B:76": "Lenovo",
    "00:15:5D": "Hyper-V",
}


#  Known Malicious Indicators 

KNOWN_MALICIOUS_PORTS = {4444, 5555, 6666, 1234, 31337, 12345, 54321}
SUSPICIOUS_PORTS = {3389, 5900, 22, 23, 135, 445, 1433, 3306}
HIGH_RISK_PORTS = {4444, 5555, 6666, 31337}


class NetworkDiscoveryEngine:
    """
    Central network discovery and monitoring engine.

    Runs on the admin PC and continuously:
    1. Scans the network to discover all devices
    2. Profiles each device's activity
    3. Detects anomalies and generates alerts
    4. Provides real-time status to the admin dashboard
    """

    def __init__(self, subnet: str = "192.168.1.0/24", admin_ip: str = "192.168.1.1"):
        self._subnet = subnet
        self._admin_ip = admin_ip
        self._lock = threading.Lock()

        # Discovered devices
        self._devices: dict[str, NetworkDevice] = {}

        # All alerts
        self._alerts: list[NetworkAlert] = []
        self._alert_counter = 0

        # Traffic flows (sender -> receiver -> count)
        self._traffic_flows: dict[str, dict] = defaultdict(lambda: {"bytes": 0, "packets": 0, "first": 0, "last": 0})

        # Activity buffer (all recent activity across the network)
        self._global_activity: list[DeviceActivity] = []
        self._max_activity = 10000

        # Scanning state
        self._scanning = False
        self._scan_thread: Optional[threading.Thread] = None
        self._scan_interval = 30  # seconds between scans

        # Stats
        self._stats = {
            "total_devices": 0,
            "online_devices": 0,
            "suspicious_devices": 0,
            "compromised_devices": 0,
            "blocked_devices": 0,
            "total_alerts": 0,
            "alerts_by_severity": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0},
            "total_activities": 0,
            "total_bytes_transferred": 0,
            "scan_count": 0,
            "last_scan_time": 0.0,
            "subnet": subnet,
            "admin_ip": admin_ip,
        }

    #  Network Scanning 

    def start_scanning(self, interval: int = 30) -> dict:
        """Start continuous network scanning."""
        if self._scanning:
            return {"status": "already_scanning"}

        self._scanning = True
        self._scan_interval = interval
        self._scan_thread = threading.Thread(
            target=self._scan_loop, daemon=True, name="network-scanner"
        )
        self._scan_thread.start()
        return {"status": "started", "subnet": self._subnet, "interval": interval}

    def stop_scanning(self) -> dict:
        """Stop network scanning."""
        self._scanning = False
        if self._scan_thread:
            self._scan_thread.join(timeout=5)
        return {"status": "stopped"}

    def scan_now(self) -> dict:
        """Perform an immediate network scan."""
        return self._perform_scan()

    def _scan_loop(self):
        """Background scan loop."""
        while self._scanning:
            try:
                self._perform_scan()
                time.sleep(self._scan_interval)
            except Exception as e:
                logger.error(f"Scan error: {e}")

    def _perform_scan(self) -> dict:
        """Perform a network scan and update device statuses."""
        start = time.time()
        self._stats["scan_count"] += 1
        self._stats["last_scan_time"] = start

        # In production, this would do real ARP/ICMP scanning
        # For demo, we simulate discovering devices
        discovered = 0
        updated = 0

        # Check all known devices and update their status
        with self._lock:
            for ip, device in self._devices.items():
                if device.status == DeviceStatus.BLOCKED:
                    continue
                # Simulate liveness check
                time_since_seen = time.time() - device.last_seen
                if time_since_seen > 120:
                    device.status = DeviceStatus.OFFLINE
                elif time_since_seen > 60:
                    device.status = DeviceStatus.ONLINE  # Still reachable
                updated += 1

        elapsed = (time.time() - start) * 1000

        # Update stats
        with self._lock:
            online = sum(1 for d in self._devices.values() if d.status == DeviceStatus.ONLINE)
            suspicious = sum(1 for d in self._devices.values() if d.status in (DeviceStatus.SUSPICIOUS, DeviceStatus.COMPROMISED))
            blocked = sum(1 for d in self._devices.values() if d.status in (DeviceStatus.BLOCKED, DeviceStatus.QUARANTINED))
            self._stats["total_devices"] = len(self._devices)
            self._stats["online_devices"] = online
            self._stats["suspicious_devices"] = suspicious
            self._stats["blocked_devices"] = blocked

        return {
            "status": "completed",
            "devices_updated": updated,
            "devices_discovered": discovered,
            "scan_time_ms": round(elapsed, 1),
            "total_devices": len(self._devices),
            "online": self._stats["online_devices"],
        }

    #  Device Management 

    def add_device(self, ip: str, mac: str = "", hostname: str = "",
                   device_type: str = "unknown", os_fingerprint: str = "",
                   open_ports: Optional[list[int]] = None) -> NetworkDevice:
        """Add or update a discovered device."""
        now = time.time()
        vendor = MAC_VENDORS.get(mac[:8], "Unknown") if mac else "Unknown"

        with self._lock:
            if ip in self._devices:
                device = self._devices[ip]
                device.last_seen = now
                if mac:
                    device.mac_address = mac
                if hostname:
                    device.hostname = hostname
                if open_ports:
                    device.open_ports = open_ports
                return device

            device = NetworkDevice(
                ip_address=ip,
                mac_address=mac or "XX:XX:XX:XX:XX:XX",
                hostname=hostname or f"device-{ip.split('.')[-1]}",
                device_type=DeviceType(device_type) if device_type in [e.value for e in DeviceType] else DeviceType.UNKNOWN,
                status=DeviceStatus.ONLINE,
                os_fingerprint=os_fingerprint,
                open_ports=open_ports or [],
                vendor=vendor,
                first_seen=now,
                last_seen=now,
            )
            self._devices[ip] = device
            self._stats["total_devices"] = len(self._devices)
            return device

    def get_device(self, ip: str) -> Optional[dict]:
        """Get a specific device's details."""
        with self._lock:
            device = self._devices.get(ip)
            return device.to_dict() if device else None

    def get_all_devices(self, status_filter: Optional[str] = None) -> list[dict]:
        """Get all discovered devices."""
        with self._lock:
            devices = list(self._devices.values())
        if status_filter:
            devices = [d for d in devices if d.status.value == status_filter]
        return [d.to_dict() for d in sorted(devices, key=lambda d: -d.risk_score)]

    def remove_device(self, ip: str) -> dict:
        """Remove a device from the network."""
        with self._lock:
            if ip in self._devices:
                del self._devices[ip]
                self._stats["total_devices"] = len(self._devices)
                return {"status": "removed", "ip": ip}
        return {"error": f"Device {ip} not found"}

    #  Activity Monitoring 

    def record_activity(self, activity: DeviceActivity) -> dict:
        """
        Record a network activity event from any device.

        This is the main ingestion point — all monitored traffic
        flows through here for classification and alerting.
        """
        with self._lock:
            # Add to global activity
            self._global_activity.append(activity)
            if len(self._global_activity) > self._max_activity:
                self._global_activity = self._global_activity[-self._max_activity:]

            # Update device activity
            if activity.src_ip in self._devices:
                device = self._devices[activity.src_ip]
                device.activity_log.append(activity)
                if len(device.activity_log) > 500:
                    device.activity_log = device.activity_log[-500:]
                device.total_bytes_out += activity.bytes_transferred
                device.last_seen = time.time()
                device.connection_count += 1
                if activity.is_suspicious:
                    device.alert_count += 1

            if activity.dst_ip in self._devices:
                device = self._devices[activity.dst_ip]
                device.total_bytes_in += activity.bytes_transferred
                device.last_seen = time.time()

            # Track traffic flow
            flow_key = f"{activity.src_ip}->{activity.dst_ip}"
            flow = self._traffic_flows[flow_key]
            flow["bytes"] += activity.bytes_transferred
            flow["packets"] += 1
            flow["first"] = flow["first"] or activity.timestamp
            flow["last"] = activity.timestamp

            self._stats["total_activities"] += 1
            self._stats["total_bytes_transferred"] += activity.bytes_transferred

        # Analyze for threats
        alerts = self._analyze_activity(activity)
        return {
            "recorded": True,
            "alerts_generated": len(alerts),
            "alerts": [a.to_dict() for a in alerts],
        }

    def _analyze_activity(self, activity: DeviceActivity) -> list[NetworkAlert]:
        """Analyze an activity event for threats."""
        alerts = []

        # Check for known malicious ports
        if activity.dst_port in HIGH_RISK_PORTS:
            alert = self._create_alert(
                severity=AlertSeverity.CRITICAL,
                source_ip=activity.src_ip,
                destination_ip=activity.dst_ip,
                title=f"Connection to known malicious port {activity.dst_port}",
                description=f"Device {activity.src_ip} connected to {activity.dst_ip}:{activity.dst_port} — known C2/backdoor port",
                activity=activity,
                mitre_technique="Application Layer Protocol",
                mitre_id="T1071",
                recommended_action="BLOCK device immediately and investigate",
            )
            alerts.append(alert)

        elif activity.dst_port in SUSPICIOUS_PORTS and activity.dst_ip != self._admin_ip:
            alert = self._create_alert(
                severity=AlertSeverity.HIGH,
                source_ip=activity.src_ip,
                destination_ip=activity.dst_ip,
                title=f"Suspicious service access on port {activity.dst_port}",
                description=f"Device {activity.src_ip} accessed {activity.dst_ip}:{activity.dst_port} — unusual service",
                activity=activity,
                mitre_technique="Remote Services",
                mitre_id="T1021",
                recommended_action="Investigate and consider isolation",
            )
            alerts.append(alert)

        # Check for data exfiltration (large outbound transfer)
        if activity.bytes_transferred > 10_000_000:  # > 10MB
            alert = self._create_alert(
                severity=AlertSeverity.HIGH,
                source_ip=activity.src_ip,
                destination_ip=activity.dst_ip,
                title=f"Large data transfer detected ({activity.bytes_transferred / 1_000_000:.1f} MB)",
                description=f"Device {activity.src_ip} transferred {activity.bytes_transferred / 1_000_000:.1f} MB to {activity.dst_ip}",
                activity=activity,
                mitre_technique="Exfiltration Over C2 Channel",
                mitre_id="T1041",
                recommended_action="Review transfer content and destination",
            )
            alerts.append(alert)

        # Check for suspicious download patterns
        if activity.activity_type == "download" and activity.is_suspicious:
            alert = self._create_alert(
                severity=AlertSeverity.MEDIUM,
                source_ip=activity.src_ip,
                destination_ip=activity.dst_ip,
                title="Suspicious download detected",
                description=f"Device {activity.src_ip} downloaded potentially malicious content from {activity.dst_ip}",
                activity=activity,
                mitre_technique="Phishing",
                mitre_id="T1566",
                recommended_action="Scan device for malware",
            )
            alerts.append(alert)

        # Check for unusual DNS queries
        if activity.activity_type == "dns_query" and activity.is_suspicious:
            alert = self._create_alert(
                severity=AlertSeverity.MEDIUM,
                source_ip=activity.src_ip,
                destination_ip=activity.dst_ip,
                title="Suspicious DNS query detected",
                description=f"Device {activity.src_ip} queried suspicious domain via {activity.dst_ip}",
                activity=activity,
                mitre_technique="Command and Control",
                mitre_id="T1071",
                recommended_action="Block DNS query and investigate device",
            )
            alerts.append(alert)

        # Update device risk score
        for alert in alerts:
            if alert.severity == AlertSeverity.CRITICAL:
                self._update_device_risk(activity.src_ip, 0.5)
                if activity.src_ip in self._devices:
                    self._devices[activity.src_ip].status = DeviceStatus.COMPROMISED
            elif alert.severity == AlertSeverity.HIGH:
                self._update_device_risk(activity.src_ip, 0.3)
                if activity.src_ip in self._devices and self._devices[activity.src_ip].status == DeviceStatus.ONLINE:
                    self._devices[activity.src_ip].status = DeviceStatus.SUSPICIOUS

        return alerts

    def _create_alert(self, severity: AlertSeverity, source_ip: str, destination_ip: str,
                      title: str, description: str, activity: Optional[DeviceActivity] = None,
                      mitre_technique: str = "", mitre_id: str = "",
                      recommended_action: str = "") -> NetworkAlert:
        """Create and store a network alert. Thread-safe, acquires lock internally."""
        self._alert_counter += 1
        alert = NetworkAlert(
            alert_id=f"NET-{self._alert_counter:06d}",
            timestamp=time.time(),
            severity=severity,
            source_ip=source_ip,
            destination_ip=destination_ip,
            title=title,
            description=description,
            activity=activity,
            mitre_technique=mitre_technique,
            mitre_id=mitre_id,
            recommended_action=recommended_action,
        )
        with self._lock:
            self._alerts.append(alert)
            self._stats["total_alerts"] = len(self._alerts)
            self._stats["alerts_by_severity"][severity.value] += 1
        return alert

    def _create_alert_no_lock(self, severity: AlertSeverity, source_ip: str, destination_ip: str,
                             title: str, description: str, activity: Optional[DeviceActivity] = None,
                             mitre_technique: str = "", mitre_id: str = "",
                             recommended_action: str = "") -> NetworkAlert:
        """Create alert when caller already holds self._lock."""
        self._alert_counter += 1
        alert = NetworkAlert(
            alert_id=f"NET-{self._alert_counter:06d}",
            timestamp=time.time(),
            severity=severity,
            source_ip=source_ip,
            destination_ip=destination_ip,
            title=title,
            description=description,
            activity=activity,
            mitre_technique=mitre_technique,
            mitre_id=mitre_id,
            recommended_action=recommended_action,
        )
        self._alerts.append(alert)
        self._stats["total_alerts"] = len(self._alerts)
        self._stats["alerts_by_severity"][severity.value] += 1
        return alert

    def _update_device_risk(self, ip: str, delta: float):
        """Increase a device's risk score."""
        with self._lock:
            if ip in self._devices:
                self._devices[ip].risk_score = min(1.0, self._devices[ip].risk_score + delta)

    #  Device Isolation & Blocking 

    def block_device(self, ip: str, reason: str = "") -> dict:
        """Block a device from the network."""
        with self._lock:
            if ip in self._devices:
                device = self._devices[ip]
                device.status = DeviceStatus.BLOCKED
                device.isolation_active = True
                device.tags.append("blocked")
                self._create_alert_no_lock(
                    AlertSeverity.HIGH, ip, self._admin_ip,
                    f"Device blocked by admin",
                    f"Device {ip} ({device.hostname}) blocked. Reason: {reason}",
                )
                self._stats["blocked_devices"] = sum(
                    1 for d in self._devices.values() if d.status in (DeviceStatus.BLOCKED, DeviceStatus.QUARANTINED)
                )
                return {"status": "blocked", "ip": ip, "hostname": device.hostname, "reason": reason}
        return {"error": f"Device {ip} not found"}

    def quarantine_device(self, ip: str, reason: str = "") -> dict:
        """Quarantine a device (allow limited access for investigation)."""
        with self._lock:
            if ip in self._devices:
                device = self._devices[ip]
                device.status = DeviceStatus.QUARANTINED
                device.isolation_active = True
                device.tags.append("quarantined")
                self._create_alert_no_lock(
                    AlertSeverity.HIGH, ip, self._admin_ip,
                    f"Device quarantined by admin",
                    f"Device {ip} ({device.hostname}) quarantined. Reason: {reason}",
                )
                self._stats["blocked_devices"] = sum(
                    1 for d in self._devices.values() if d.status in (DeviceStatus.BLOCKED, DeviceStatus.QUARANTINED)
                )
                return {"status": "quarantined", "ip": ip, "hostname": device.hostname, "reason": reason}
        return {"error": f"Device {ip} not found"}

    def unblock_device(self, ip: str) -> dict:
        """Unblock/quarantine a device."""
        with self._lock:
            if ip in self._devices:
                device = self._devices[ip]
                device.status = DeviceStatus.ONLINE
                device.isolation_active = False
                device.risk_score = max(0, device.risk_score - 0.3)
                if "blocked" in device.tags:
                    device.tags.remove("blocked")
                if "quarantined" in device.tags:
                    device.tags.remove("quarantined")
                self._stats["blocked_devices"] = sum(
                    1 for d in self._devices.values() if d.status in (DeviceStatus.BLOCKED, DeviceStatus.QUARANTINED)
                )
                return {"status": "unblocked", "ip": ip}
        return {"error": f"Device {ip} not found"}

    #  Query & Stats 

    def get_alerts(self, severity: Optional[str] = None, limit: int = 100) -> list[dict]:
        """Get network alerts."""
        with self._lock:
            alerts = list(self._alerts)
        if severity:
            alerts = [a for a in alerts if a.severity.value == severity]
        return [a.to_dict() for a in alerts[-limit:]]

    def acknowledge_alert(self, alert_id: str) -> dict:
        """Acknowledge an alert."""
        with self._lock:
            for alert in self._alerts:
                if alert.alert_id == alert_id:
                    alert.is_acknowledged = True
                    return {"status": "acknowledged", "alert_id": alert_id}
        return {"error": f"Alert {alert_id} not found"}

    def get_traffic_flows(self, limit: int = 50) -> list[dict]:
        """Get top traffic flows by volume."""
        flows = []
        for key, data in self._traffic_flows.items():
            parts = key.split("->")
            if len(parts) == 2:
                flows.append({
                    "src_ip": parts[0],
                    "dst_ip": parts[1],
                    "bytes": data["bytes"],
                    "packets": data["packets"],
                    "first_seen": data["first"],
                    "last_seen": data["last"],
                })
        flows.sort(key=lambda f: -f["bytes"])
        return flows[:limit]

    def get_global_activity(self, limit: int = 100, activity_type: Optional[str] = None) -> list[dict]:
        """Get recent network-wide activity."""
        with self._lock:
            activity = list(self._global_activity)
        if activity_type:
            activity = [a for a in activity if a.activity_type == activity_type]
        return [a.to_dict() for a in activity[-limit:]]

    def get_network_map(self) -> dict:
        """Get a network map showing all devices and their connections."""
        devices = []
        connections = []

        with self._lock:
            for ip, device in self._devices.items():
                devices.append({
                    "ip": ip,
                    "hostname": device.hostname,
                    "status": device.status.value,
                    "device_type": device.device_type.value,
                    "risk_score": device.risk_score,
                    "vendor": device.vendor,
                })

        for key, data in self._traffic_flows.items():
            parts = key.split("->")
            if len(parts) == 2:
                connections.append({
                    "source": parts[0],
                    "target": parts[1],
                    "bytes": data["bytes"],
                    "packets": data["packets"],
                })

        return {"devices": devices, "connections": connections}

    def get_stats(self) -> dict:
        """Get comprehensive network monitoring statistics."""
        with self._lock:
            stats = dict(self._stats)
        stats["scan_active"] = self._scanning
        stats["traffic_flows"] = len(self._traffic_flows)
        return stats
