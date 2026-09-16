"""Network Behavior Analyzer — tracks per-IP and per-host connection patterns.

Detects behavioral anomalies in network traffic:
- Timing patterns (unusual hours, periodic beacons)
- Connection volume anomalies (bursts, scans)
- Data transfer patterns (exfiltration, C2)
- Lateral movement detection
- Protocol usage anomalies

Complements the packet-level classification with session-level intelligence.
"""

from __future__ import annotations

import math
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class BehaviorSignal:
    """A behavioral anomaly signal from the analyzer."""
    signal_type: str  # timing, volume, protocol, lateral, exfil, beacon
    severity: str  # critical, high, medium, low, info
    score: float  # 0.0 - 1.0
    description: str
    source_ip: str
    evidence: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "signal_type": self.signal_type,
            "severity": self.severity,
            "score": round(self.score, 3),
            "description": self.description,
            "source_ip": self.source_ip,
            "evidence": self.evidence,
        }


class IPProfile:
    """Behavioral profile for a single IP address."""

    def __init__(self, ip: str):
        self.ip = ip
        self.first_seen = time.time()
        self.last_seen = time.time()
        self.total_connections = 0
        self.connections: deque = deque(maxlen=1000)

        # Per-destination tracking
        self.dst_ports: dict[int, int] = defaultdict(int)
        self.dst_ips: dict[str, int] = defaultdict(int)
        self.protocols: dict[str, int] = defaultdict(int)

        # Timing
        self.hour_histogram = [0] * 24
        self.inter_arrival_times: list[float] = []

        # Volume
        self.total_bytes_sent = 0
        self.total_bytes_recv = 0
        self.transfer_sizes: list[int] = []

    def record_connection(
        self, dst_ip: str, dst_port: int, protocol: str,
        bytes_sent: int = 0, bytes_recv: int = 0, timestamp: float = None,
    ):
        ts = timestamp or time.time()
        self.last_seen = ts
        self.total_connections += 1

        self.connections.append({
            "timestamp": ts, "dst_ip": dst_ip, "dst_port": dst_port,
            "protocol": protocol, "bytes_sent": bytes_sent, "bytes_recv": bytes_recv,
        })

        self.dst_ports[dst_port] += 1
        self.dst_ips[dst_ip] += 1
        self.protocols[protocol.upper()] += 1
        self.total_bytes_sent += bytes_sent
        self.total_bytes_recv += bytes_recv
        self.transfer_sizes.append(bytes_sent + bytes_recv)

        # Hour histogram
        from datetime import datetime, timezone
        hour = datetime.fromtimestamp(ts, tz=timezone.utc).hour
        self.hour_histogram[hour] += 1

        # Inter-arrival time
        if len(self.connections) > 1:
            prev_ts = self.connections[-2]["timestamp"]
            iat = ts - prev_ts
            if 0 < iat < 3600:
                self.inter_arrival_times.append(iat)


class NetworkBehaviorAnalyzer:
    """Analyze behavioral patterns across all tracked IPs."""

    # Thresholds
    PORT_SCAN_THRESHOLD = 10  # unique ports in window
    BURST_THRESHOLD = 50  # connections in 60 seconds
    EXFIL_THRESHOLD = 1_000_000  # 1MB outbound
    BEACON_REGULARITY_THRESHOLD = 0.15  # low IAT variance = beacon
    LATERAL_MOVEMENT_THRESHOLD = 5  # unique internal IPs contacted

    INTERNAL_IP_PREFIXES = ("10.", "172.16.", "172.17.", "172.18.", "172.19.",
                           "172.20.", "172.21.", "172.22.", "172.23.", "172.24.",
                           "172.25.", "172.26.", "172.27.", "172.28.", "172.29.",
                           "172.30.", "172.31.", "192.168.")

    def __init__(self):
        self._profiles: dict[str, IPProfile] = {}
        self._signals: deque[BehaviorSignal] = deque(maxlen=10000)
        self._stats = {
            "total_analyzed": 0,
            "signals_generated": 0,
            "unique_ips": 0,
            "by_type": defaultdict(int),
        }

    def observe_connection(
        self, src_ip: str, dst_ip: str, dst_port: int,
        protocol: str, bytes_sent: int = 0, bytes_recv: int = 0,
        timestamp: float = None,
    ) -> list[BehaviorSignal]:
        """Observe a connection and return any behavioral signals."""
        signals = []
        ts = timestamp or time.time()

        # Get or create profile
        profile = self._get_or_create_profile(src_ip)
        profile.record_connection(dst_ip, dst_port, protocol, bytes_sent, bytes_recv, ts)

        self._stats["total_analyzed"] += 1

        # Run all detectors
        signals.extend(self._detect_port_scan(profile))
        signals.extend(self._detect_volume_burst(profile))
        signals.extend(self._detect_data_exfiltration(profile, dst_ip, bytes_sent))
        signals.extend(self._detect_beaconing(profile))
        signals.extend(self._detect_lateral_movement(profile))
        signals.extend(self._detect_unusual_hours(profile))
        signals.extend(self._detect_protocol_anomaly(profile))

        # Store signals
        for sig in signals:
            self._signals.append(sig)
            self._stats["signals_generated"] += 1
            self._stats["by_type"][sig.signal_type] += 1

        return signals

    def _detect_port_scan(self, profile: IPProfile) -> list[BehaviorSignal]:
        """Detect port scanning behavior."""
        signals = []
        now = time.time()

        # Count unique ports in last 60 seconds
        recent_ports = set()
        for conn in profile.connections:
            if now - conn["timestamp"] < 60:
                recent_ports.add(conn["dst_port"])

        if len(recent_ports) >= self.PORT_SCAN_THRESHOLD:
            severity = "critical" if len(recent_ports) >= 20 else "high"
            signals.append(BehaviorSignal(
                signal_type="port_scan",
                severity=severity,
                score=min(1.0, len(recent_ports) / 30),
                description=f"Port scan detected: {profile.ip} probed {len(recent_ports)} unique ports in 60s",
                source_ip=profile.ip,
                evidence={"unique_ports": len(recent_ports), "ports": list(recent_ports)[:20]},
            ))

        return signals

    def _detect_volume_burst(self, profile: IPProfile) -> list[BehaviorSignal]:
        """Detect traffic bursts."""
        signals = []
        now = time.time()

        recent = [c for c in profile.connections if now - c["timestamp"] < 60]
        if len(recent) >= self.BURST_THRESHOLD:
            total_bytes = sum(c["bytes_sent"] + c["bytes_recv"] for c in recent)
            signals.append(BehaviorSignal(
                signal_type="volume",
                severity="high" if total_bytes > 10_000_000 else "medium",
                score=min(1.0, len(recent) / 200),
                description=f"Traffic burst from {profile.ip}: {len(recent)} connections in 60s ({total_bytes:,} bytes)",
                source_ip=profile.ip,
                evidence={"connections_60s": len(recent), "bytes_60s": total_bytes},
            ))

        return signals

    def _detect_data_exfiltration(self, profile: IPProfile, dst_ip: str, bytes_sent: int) -> list[BehaviorSignal]:
        """Detect large outbound data transfers (possible exfiltration)."""
        signals = []

        # Single large transfer
        if bytes_sent > self.EXFIL_THRESHOLD:
            is_external = not any(dst_ip.startswith(p) for p in self.INTERNAL_IP_PREFIXES)
            if is_external:
                signals.append(BehaviorSignal(
                    signal_type="exfil",
                    severity="critical",
                    score=min(1.0, bytes_sent / 10_000_000),
                    description=f"Large outbound transfer from {profile.ip} to external IP {dst_ip} ({bytes_sent:,} bytes)",
                    source_ip=profile.ip,
                    evidence={"bytes_sent": bytes_sent, "dst_ip": dst_ip},
                ))

        # Cumulative exfiltration (many small transfers to same IP)
        now = time.time()
        recent_to_same = sum(
            c["bytes_sent"] for c in profile.connections
            if c["dst_ip"] == dst_ip and now - c["timestamp"] < 300
        )
        if recent_to_same > 5_000_000:
            is_external = not any(dst_ip.startswith(p) for p in self.INTERNAL_IP_PREFIXES)
            if is_external:
                signals.append(BehaviorSignal(
                    signal_type="exfil",
                    severity="high",
                    score=min(1.0, recent_to_same / 20_000_000),
                    description=f"Possible slow exfiltration: {profile.ip} sent {recent_to_same:,} bytes to {dst_ip} in 5 min",
                    source_ip=profile.ip,
                    evidence={"bytes_5min": recent_to_same, "dst_ip": dst_ip},
                ))

        return signals

    def _detect_beaconing(self, profile: IPProfile) -> list[BehaviorSignal]:
        """Detect C2 beaconing (regular communication intervals)."""
        signals = []

        if len(profile.inter_arrival_times) < 10:
            return signals

        # Check regularity of inter-arrival times
        iats = profile.inter_arrival_times[-50:]
        mean_iat = sum(iats) / len(iats)
        if mean_iat < 0.5:
            return signals  # Too fast to be beaconing

        variance = sum((x - mean_iat) ** 2 for x in iats) / len(iats)
        cv = math.sqrt(variance) / max(mean_iat, 0.01)  # Coefficient of variation

        if cv < self.BEACON_REGULARITY_THRESHOLD and len(iats) >= 10:
            signals.append(BehaviorSignal(
                signal_type="beacon",
                severity="high",
                score=min(1.0, 1.0 - cv),
                description=f"C2 beacon pattern from {profile.ip}: regular intervals ({mean_iat:.1f}s avg, CV={cv:.3f})",
                source_ip=profile.ip,
                evidence={
                    "avg_interval": round(mean_iat, 2),
                    "coefficient_of_variation": round(cv, 4),
                    "sample_count": len(iats),
                },
            ))

        return signals

    def _detect_lateral_movement(self, profile: IPProfile) -> list[BehaviorSignal]:
        """Detect lateral movement (contacting many internal IPs)."""
        signals = []

        now = time.time()
        recent_internal = set()
        for conn in profile.connections:
            if now - conn["timestamp"] < 600:  # Last 10 minutes
                if any(conn["dst_ip"].startswith(p) for p in self.INTERNAL_IP_PREFIXES):
                    recent_internal.add(conn["dst_ip"])

        if len(recent_internal) >= self.LATERAL_MOVEMENT_THRESHOLD:
            signals.append(BehaviorSignal(
                signal_type="lateral",
                severity="critical" if len(recent_internal) >= 10 else "high",
                score=min(1.0, len(recent_internal) / 15),
                description=f"Lateral movement from {profile.ip}: contacted {len(recent_internal)} internal hosts in 10 min",
                source_ip=profile.ip,
                evidence={"internal_hosts": list(recent_internal)[:20]},
            ))

        return signals

    def _detect_unusual_hours(self, profile: IPProfile) -> list[BehaviorSignal]:
        """Detect connections during unusual hours (2-5 AM)."""
        signals = []

        if profile.total_connections < 20:
            return signals

        # Check if significant activity during off-hours
        off_hours = sum(profile.hour_histogram[h] for h in [2, 3, 4])
        total = sum(profile.hour_histogram) or 1

        off_hours_ratio = off_hours / total
        if off_hours_ratio > 0.3 and profile.total_connections > 30:
            signals.append(BehaviorSignal(
                signal_type="timing",
                severity="medium",
                score=min(1.0, off_hours_ratio * 2),
                description=f"Unusual activity from {profile.ip}: {off_hours_ratio:.0%} of connections during 2-5 AM",
                source_ip=profile.ip,
                evidence={
                    "off_hours_percentage": round(off_hours_ratio * 100, 1),
                    "total_connections": profile.total_connections,
                },
            ))

        return signals

    def _detect_protocol_anomaly(self, profile: IPProfile) -> list[BehaviorSignal]:
        """Detect unusual protocol usage patterns."""
        signals = []

        if profile.total_connections < 10:
            return signals

        # Check for protocol inconsistency
        for protocol, count in profile.protocols.items():
            ratio = count / max(profile.total_connections, 1)
            # Very unusual protocols
            if protocol in ("ICMP", "GRE", "ESP") and count > 5:
                signals.append(BehaviorSignal(
                    signal_type="protocol",
                    severity="medium",
                    score=0.4,
                    description=f"Unusual protocol {protocol} from {profile.ip}: {count} connections",
                    source_ip=profile.ip,
                    evidence={"protocol": protocol, "count": count},
                ))

        return signals

    def get_ip_profile(self, ip: str) -> Optional[dict]:
        profile = self._profiles.get(ip)
        if not profile:
            return None
        return {
            "ip": profile.ip,
            "total_connections": profile.total_connections,
            "unique_dst_ips": len(profile.dst_ips),
            "unique_dst_ports": len(profile.dst_ports),
            "protocols": dict(profile.protocols),
            "total_bytes_sent": profile.total_bytes_sent,
            "total_bytes_recv": profile.total_bytes_recv,
            "first_seen": profile.first_seen,
            "last_seen": profile.last_seen,
        }

    def get_all_signals(self, limit: int = 50, severity_filter: str = None) -> list[dict]:
        signals = list(self._signals)
        if severity_filter:
            signals = [s for s in signals if s.severity == severity_filter]
        return [s.to_dict() for s in signals[-limit:]]

    def get_top_offenders(self, limit: int = 10) -> list[dict]:
        """Get IPs with most behavioral signals."""
        ip_counts = defaultdict(int)
        for sig in self._signals:
            ip_counts[sig.source_ip] += 1

        sorted_ips = sorted(ip_counts.items(), key=lambda x: x[1], reverse=True)[:limit]
        return [{"ip": ip, "signal_count": count} for ip, count in sorted_ips]

    def get_stats(self) -> dict:
        return {
            "total_analyzed": self._stats["total_analyzed"],
            "signals_generated": self._stats["signals_generated"],
            "unique_ips": len(self._profiles),
            "by_type": dict(self._stats["by_type"]),
            "top_offenders": self.get_top_offenders(5),
        }

    def _get_or_create_profile(self, ip: str) -> IPProfile:
        if ip not in self._profiles:
            self._profiles[ip] = IPProfile(ip)
            self._stats["unique_ips"] = len(self._profiles)
        return self._profiles[ip]


# Singleton
behavior_analyzer = NetworkBehaviorAnalyzer()
