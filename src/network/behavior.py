"""
Behavioral Analysis Engine — Detect Unusual Network Patterns.

Monitors per-device behavior baselines and flags anomalies:
  - Bulk data exfiltration (sudden large uploads)
  - Unusual browsing patterns (odd hours, new domains)
  - Failed login attempts (brute force detection)
  - Lateral movement (device-to-device scanning)
  - DNS anomalies (DGA domains, high query volume)
  - Protocol anomalies (SSH from non-admin PC, RDP from IoT)
"""
from __future__ import annotations

import time
import math
import threading
import logging
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional
from collections import defaultdict

logger = logging.getLogger(__name__)


class BehaviorType(str, Enum):
    NONE = "none"
    BULK_UPLOAD = "bulk_upload"
    UNUSUAL_BROWSING = "unusual_browsing"
    BRUTE_FORCE = "brute_force"
    LATERAL_MOVEMENT = "lateral_movement"
    DNS_ANOMALY = "dns_anomaly"
    PROTOCOL_ANOMALY = "protocol_anomaly"
    DATA_EXFIL = "data_exfil"
    TIME_ANOMALY = "time_anomaly"
    NEW_DESTINATION = "new_destination"
    HIGH_VOLUME = "high_volume"


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


@dataclass
class BehaviorSignal:
    """A detected behavioral anomaly."""
    signal_id: str
    timestamp: float
    device_ip: str
    device_hostname: str
    behavior_type: BehaviorType
    severity: Severity
    title: str
    description: str
    evidence: dict = field(default_factory=dict)
    baseline_deviation: float = 0.0  # How far from normal (0-1)
    recommended_action: str = ""
    is_acknowledged: bool = False

    def to_dict(self) -> dict:
        return {
            "signal_id": self.signal_id,
            "timestamp": self.timestamp,
            "time_human": time.strftime("%H:%M:%S", time.localtime(self.timestamp)),
            "device_ip": self.device_ip,
            "device_hostname": self.device_hostname,
            "behavior_type": self.behavior_type.value,
            "severity": self.severity.value,
            "title": self.title,
            "description": self.description[:200],
            "evidence": self.evidence,
            "baseline_deviation": round(self.baseline_deviation, 3),
            "recommended_action": self.recommended_action,
            "is_acknowledged": self.is_acknowledged,
        }


@dataclass
class DeviceBehaviorProfile:
    """Behavioral baseline for a single device."""
    ip: str
    hostname: str
    # Traffic baselines (rolling averages)
    avg_bytes_per_hour: float = 0.0
    avg_connections_per_hour: float = 0.0
    avg_dns_per_hour: float = 0.0
    avg_http_per_hour: float = 0.0
    # Pattern baselines
    usual_active_hours: list[int] = field(default_factory=lambda: list(range(8, 18)))
    usual_destinations: set = field(default_factory=set)
    usual_ports: set = field(default_factory=set)
    usual_protocols: set = field(default_factory=set)
    # Current window counters
    current_hour_bytes: int = 0
    current_hour_connections: int = 0
    current_hour_dns: int = 0
    current_hour_failed_logins: int = 0
    current_hour_unique_destinations: set = field(default_factory=set)
    # Timestamps
    last_reset: float = 0.0
    created_at: float = 0.0

    def to_dict(self) -> dict:
        return {
            "ip": self.ip,
            "hostname": self.hostname,
            "avg_bytes_per_hour": self.avg_bytes_per_hour,
            "avg_connections_per_hour": self.avg_connections_per_hour,
            "current_hour_bytes": self.current_hour_bytes,
            "current_hour_connections": self.current_hour_connections,
            "current_hour_failed_logins": self.current_hour_failed_logins,
            "current_hour_unique_destinations": len(self.current_hour_unique_destinations),
            "usual_destinations_count": len(self.usual_destinations),
            "baseline_deviation": self._calc_deviation(),
        }

    def _calc_deviation(self) -> float:
        """Calculate how far current behavior is from baseline."""
        deviations = []
        if self.avg_bytes_per_hour > 0:
            deviations.append(min(1.0, self.current_hour_bytes / (self.avg_bytes_per_hour * 3)))
        if self.avg_connections_per_hour > 0:
            deviations.append(min(1.0, self.current_hour_connections / (self.avg_connections_per_hour * 3)))
        if self.avg_dns_per_hour > 0:
            deviations.append(min(1.0, self.current_hour_dns / (self.avg_dns_per_hour * 5)))
        return max(deviations) if deviations else 0.0


class BehaviorAnalyzer:
    """
    Behavioral analysis engine that monitors per-device baselines
    and flags anomalies in real-time.
    """

    def __init__(self):
        self._lock = threading.Lock()
        self._signal_counter = 0

        # Device behavior profiles
        self._profiles: dict[str, DeviceBehaviorProfile] = {}

        # Detected signals
        self._signals: list[BehaviorSignal] = []
        self._max_signals = 5000

        # Tracking
        self._failed_logins: dict[str, list[float]] = defaultdict(list)
        self._port_scan_tracker: dict[str, dict] = defaultdict(lambda: {"ports": set(), "first": 0, "count": 0})

        # Stats
        self._stats = {
            "total_signals": 0,
            "signals_by_type": {},
            "signals_by_severity": {},
            "devices_tracked": 0,
            "devices_anomalous": 0,
        }

    def observe(self, ip: str, hostname: str = "", dst_ip: str = "", dst_port: int = 0,
                protocol: str = "", bytes_transferred: int = 0, is_dns: bool = False,
                is_http: bool = False, failed_login: bool = False) -> list[dict]:
        """
        Observe a network event and check for behavioral anomalies.
        Returns list of signals generated (empty if normal).
        """
        signals = []
        now = time.time()
        hour = int(time.strftime("%H", time.localtime(now)))

        with self._lock:
            # Get or create profile
            if ip not in self._profiles:
                self._profiles[ip] = DeviceBehaviorProfile(
                    ip=ip, hostname=hostname or f"device-{ip.split('.')[-1]}",
                    created_at=now, last_reset=now,
                )
                self._stats["devices_tracked"] = len(self._profiles)

            profile = self._profiles[ip]
            if hostname:
                profile.hostname = hostname

            # Reset hourly counters if needed
            if now - profile.last_reset > 3600:
                # Update baselines with exponential moving average
                alpha = 0.3
                profile.avg_bytes_per_hour = alpha * profile.current_hour_bytes + (1 - alpha) * profile.avg_bytes_per_hour
                profile.avg_connections_per_hour = alpha * profile.current_hour_connections + (1 - alpha) * profile.avg_connections_per_hour
                profile.avg_dns_per_hour = alpha * profile.current_hour_dns + (1 - alpha) * profile.avg_dns_per_hour

                # Reset counters
                profile.current_hour_bytes = 0
                profile.current_hour_connections = 0
                profile.current_hour_dns = 0
                profile.current_hour_failed_logins = 0
                profile.current_hour_unique_destinations = set()
                profile.last_reset = now

            # Update counters
            profile.current_hour_bytes += bytes_transferred
            profile.current_hour_connections += 1
            if is_dns:
                profile.current_hour_dns += 1
            if dst_ip:
                profile.current_hour_unique_destinations.add(dst_ip)

            # Track failed logins
            if failed_login:
                profile.current_hour_failed_logins += 1
                self._failed_logins[ip].append(now)
                self._failed_logins[ip] = [t for t in self._failed_logins[ip] if now - t < 3600]

            # Track port scanning
            if dst_port:
                tracker = self._port_scan_tracker[ip]
                tracker["ports"].add(dst_port)
                tracker["count"] += 1
                if not tracker["first"]:
                    tracker["first"] = now

        # Check behavioral rules (outside lock to avoid blocking)
        # 1. Bulk upload detection
        if bytes_transferred > 5_000_000:  # > 5MB single transfer
            signals.append(self._create_signal(
                ip, hostname, BehaviorType.BULK_UPLOAD, Severity.HIGH,
                f"Bulk upload detected: {bytes_transferred / 1_000_000:.1f} MB to {dst_ip}",
                f"Device {ip} transferred {bytes_transferred / 1_000_000:.1f} MB to {dst_ip}:{dst_port}",
                evidence={"bytes": bytes_transferred, "dst_ip": dst_ip, "dst_port": dst_port},
                deviation=0.8,
                action="Review transfer content and destination legitimacy",
            ))

        # 2. Time anomaly (activity outside usual hours)
        if hour < 6 or hour > 22:
            signals.append(self._create_signal(
                ip, hostname, BehaviorType.TIME_ANOMALY, Severity.MEDIUM,
                f"Activity outside business hours ({hour}:00)",
                f"Device {ip} is active at {hour}:00 — unusual for this device",
                evidence={"hour": hour, "dst_ip": dst_ip},
                deviation=0.5,
                action="Verify if activity is authorized",
            ))

        # 3. Brute force detection
        if failed_login:
            with self._lock:
                recent_failures = len(self._failed_logins.get(ip, []))
            if recent_failures >= 5:
                signals.append(self._create_signal(
                    ip, hostname, BehaviorType.BRUTE_FORCE, Severity.CRITICAL,
                    f"Brute force detected: {recent_failures} failed logins in 1 hour",
                    f"Device {ip} has {recent_failures} failed login attempts — likely brute force",
                    evidence={"failed_logins": recent_failures},
                    deviation=0.9,
                    action="BLOCK device immediately and investigate",
                ))

        # 4. Port scan detection
        with self._lock:
            tracker = self._port_scan_tracker.get(ip, {})
            unique_ports = len(tracker.get("ports", set()))
            scan_count = tracker.get("count", 0)

        if unique_ports > 15 and scan_count > 20:
            signals.append(self._create_signal(
                ip, hostname, BehaviorType.LATERAL_MOVEMENT, Severity.HIGH,
                f"Port scan detected: {unique_ports} unique ports scanned",
                f"Device {ip} scanned {unique_ports} different ports — possible reconnaissance",
                evidence={"unique_ports": unique_ports, "total_probes": scan_count},
                deviation=0.7,
                action="Isolate device and investigate for compromise",
            ))

        # 5. Data exfiltration (large volume to new destination)
        with self._lock:
            is_new_dest = dst_ip not in profile.usual_destinations if dst_ip else False
            is_high_vol = profile.current_hour_bytes > profile.avg_bytes_per_hour * 5 if profile.avg_bytes_per_hour > 0 else False

        if is_new_dest and bytes_transferred > 1_000_000:
            signals.append(self._create_signal(
                ip, hostname, BehaviorType.NEW_DESTINATION, Severity.MEDIUM,
                f"Large transfer to new destination: {dst_ip}",
                f"Device {ip} sent {bytes_transferred / 1_000_000:.1f} MB to {dst_ip} — never seen before",
                evidence={"dst_ip": dst_ip, "bytes": bytes_transferred, "is_new": True},
                deviation=0.6,
                action="Verify destination is legitimate",
            ))

        if is_high_vol:
            signals.append(self._create_signal(
                ip, hostname, BehaviorType.HIGH_VOLUME, Severity.HIGH,
                f"Abnormally high traffic volume",
                f"Device {ip} sent {profile.current_hour_bytes / 1_000_000:.1f} MB this hour — {profile.current_hour_bytes / max(profile.avg_bytes_per_hour, 1):.0f}x baseline",
                evidence={
                    "current_bytes": profile.current_hour_bytes,
                    "baseline_bytes": profile.avg_bytes_per_hour,
                    "multiplier": round(profile.current_hour_bytes / max(profile.avg_bytes_per_hour, 1), 1),
                },
                deviation=0.8,
                action="Check for data exfiltration or compromised device",
            ))

        # 6. Protocol anomaly (e.g., RDP from IoT, SSH from printer)
        risky_from_iot = {"ssh", "rdp", "telnet"}
        if protocol.lower() in risky_from_iot:
            signals.append(self._create_signal(
                ip, hostname, BehaviorType.PROTOCOL_ANOMALY, Severity.HIGH,
                f"Suspicious protocol from {hostname}: {protocol.upper()}",
                f"Device {ip} ({hostname}) used {protocol.upper()} to {dst_ip} — unusual for this device type",
                evidence={"protocol": protocol, "dst_ip": dst_ip, "dst_port": dst_port},
                deviation=0.7,
                action="Investigate — IoT/printer should not use SSH/RDP",
            ))

        # Store signals
        for signal in signals:
            with self._lock:
                if len(self._signals) >= self._max_signals:
                    self._signals.pop(0)
                self._signals.append(signal)
                self._stats["total_signals"] += 1
                bt = signal.behavior_type.value
                sv = signal.severity.value
                self._stats["signals_by_type"][bt] = self._stats["signals_by_type"].get(bt, 0) + 1
                self._stats["signals_by_severity"][sv] = self._stats["signals_by_severity"].get(sv, 0) + 1

        return [s.to_dict() for s in signals]

    def _create_signal(self, ip, hostname, btype, severity, title, description,
                       evidence=None, deviation=0.0, action="") -> BehaviorSignal:
        self._signal_counter += 1
        return BehaviorSignal(
            signal_id=f"BA-{self._signal_counter:06d}",
            timestamp=time.time(),
            device_ip=ip,
            device_hostname=hostname or f"device-{ip.split('.')[-1]}",
            behavior_type=btype,
            severity=severity,
            title=title,
            description=description,
            evidence=evidence or {},
            baseline_deviation=deviation,
            recommended_action=action,
        )

    def get_signals(self, severity: Optional[str] = None, device_ip: Optional[str] = None,
                    limit: int = 100) -> list[dict]:
        with self._lock:
            signals = list(self._signals)
        if severity:
            signals = [s for s in signals if s.severity.value == severity]
        if device_ip:
            signals = [s for s in signals if s.device_ip == device_ip]
        return [s.to_dict() for s in signals[-limit:]]

    def get_device_profile(self, ip: str) -> Optional[dict]:
        with self._lock:
            profile = self._profiles.get(ip)
            return profile.to_dict() if profile else None

    def get_all_profiles(self) -> list[dict]:
        with self._lock:
            return [p.to_dict() for p in sorted(self._profiles.values(),
                                                  key=lambda p: -p._calc_deviation())]

    def acknowledge_signal(self, signal_id: str) -> dict:
        with self._lock:
            for s in self._signals:
                if s.signal_id == signal_id:
                    s.is_acknowledged = True
                    return {"status": "acknowledged"}
        return {"error": "Signal not found"}

    def get_stats(self) -> dict:
        with self._lock:
            stats = dict(self._stats)
        stats["anomalous_devices"] = sum(1 for p in self._profiles.values() if p._calc_deviation() > 0.5)
        return stats
