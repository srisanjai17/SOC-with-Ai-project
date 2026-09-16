"""
Lateral Movement Detection Engine

Detects adversaries moving across the network after initial compromise by:
1. Tracking cross-segment connections (who talks to whom)
2. Monitoring credential usage patterns (RDP, SSH, SMB, WinRM)
3. Detecting beaconing between internal hosts
4. Identifying port scanning / enumeration
5. Spotting pass-the-hash / pass-the-ticket indicators
6. Mapping the kill chain progression (recon -> lateral -> escalate)
"""

import time
import threading
import logging
from collections import defaultdict
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional

logger = logging.getLogger(__name__)


#  Well-known lateral movement ports 
CREDENTIAL_PORTS = {
    22:    ("SSH", "Secure Shell remote access"),
    23:    ("Telnet", "Unencrypted remote access"),
    135:   ("RPC/DCOM", "Windows DCOM/RPC endpoint mapper"),
    139:   ("NetBIOS", "Legacy SMB file sharing"),
    389:   ("LDAP", "Active Directory authentication"),
    445:   ("SMB", "Windows file sharing / lateral movement"),
    593:   ("RPC/HTTP", "Exchange / Outlook RPC"),
    3389:  ("RDP", "Remote Desktop Protocol"),
    5985:  ("WinRM/HTTP", "Windows Remote Management"),
    5986:  ("WinRM/HTTPS", "Windows Remote Management (SSL)"),
    4786:  ("Smart Install", "Cisco smart install exploitation"),
}

SCANNING_PORTS = {22, 23, 80, 135, 139, 443, 445, 3306, 3389, 5432, 8080, 8443}

# MITRE ATT&CK techniques for lateral movement
MITRE_TECHNIQUES = {
    "smb_lateral":    ("T1021.002", "Remote Services: SMB/Windows Admin Shares"),
    "rdp_lateral":    ("T1021.001", "Remote Services: RDP"),
    "ssh_lateral":    ("T1021.004", "Remote Services: SSH"),
    "winrm_lateral":  ("T1021.006", "Remote Services: Windows Remote Management"),
    "dcom_lateral":   ("T1021.003", "Remote Services: DCOM"),
    "pass_the_hash":  ("T1550.002", "Use Alternate Authentication: Pass the Hash"),
    "port_scan":      ("T1046", "Network Service Discovery"),
    "dns_enum":       ("T1087.004", "Account Discovery: Domain Account"),
    "beaconing":      ("T1071", "Application Layer Protocol"),
    "credential_harvest": ("T1003", "OS Credential Dumping"),
}


class MovementPattern(Enum):
    """Types of lateral movement patterns detected."""
    RDP_MOVEMENT = "rdp_movement"
    SSH_MOVEMENT = "ssh_movement"
    SMB_MOVEMENT = "smb_movement"
    WINRM_MOVEMENT = "winrm_movement"
    DCOM_MOVEMENT = "dcom_movement"
    PORT_SCAN = "port_scanning"
    BEACONING = "beaconing"
    PASS_THE_HASH = "pass_the_hash"
    CREDENTIAL_HARVEST = "credential_harvest"
    ANOMALOUS_CONNECTION = "anomalous_connection"
    CHAIN_DETECTED = "kill_chain_progression"


class Severity(Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass
class Connection:
    """A connection between two hosts."""
    src_ip: str
    dst_ip: str
    dst_port: int
    protocol: str
    timestamp: float
    length: int = 0
    payload_preview: str = ""


@dataclass
class CredentialEvent:
    """A credential-based access event."""
    src_ip: str
    dst_ip: str
    port: int
    service: str
    timestamp: float
    is_success: bool = True
    username: str = ""


@dataclass
class MovementAlert:
    """A lateral movement alert."""
    alert_id: str
    timestamp: float
    pattern: MovementPattern
    severity: Severity
    title: str
    description: str
    src_ip: str
    dst_ip: str
    dst_port: int
    service: str
    mitre_technique: str
    mitre_id: str
    kill_chain_stage: str
    evidence: list = field(default_factory=list)
    recommended_actions: list = field(default_factory=list)
    risk_score: float = 0.0


@dataclass
class HostProfile:
    """Behavioral profile for a single host."""
    ip: str
    first_seen: float = 0.0
    last_seen: float = 0.0
    connections_to: dict = field(default_factory=lambda: defaultdict(int))
    connections_from: dict = field(default_factory=lambda: defaultdict(int))
    ports_used: dict = field(default_factory=lambda: defaultdict(int))
    ports_scanned: set = field(default_factory=set)
    credential_events: list = field(default_factory=list)
    unique_services_accessed: set = field(default_factory=set)
    outbound_destinations: set = field(default_factory=set)
    internal_targets: set = field(default_factory=set)
    total_bytes_sent: int = 0
    total_bytes_received: int = 0
    total_connections: int = 0
    connection_times: list = field(default_factory=list)

    def add_connection(self, conn: Connection, is_outbound: bool):
        self.last_seen = conn.timestamp
        self.total_connections += 1
        self.connection_times.append(conn.timestamp)
        self.ports_used[conn.dst_port] += 1
        if is_outbound:
            self.connections_to[conn.dst_ip] += 1
            self.outbound_destinations.add(conn.dst_ip)
            self.total_bytes_sent += conn.length
            if self._is_internal(conn.dst_ip):
                self.internal_targets.add(conn.dst_ip)
        else:
            self.connections_from[conn.src_ip] += 1
            self.total_bytes_received += conn.length
        # Keep only last 500 connection times
        if len(self.connection_times) > 500:
            self.connection_times = self.connection_times[-500:]

    def add_credential_event(self, evt: CredentialEvent):
        self.credential_events.append(evt)
        self.unique_services_accessed.add(evt.service)
        if len(self.credential_events) > 200:
            self.credential_events = self.credential_events[-200:]

    @staticmethod
    def _is_internal(ip: str) -> bool:
        return ip.startswith("10.") or ip.startswith("192.168.") or ip.startswith("172.")


class LateralMovementDetector:
    """
    Detects lateral movement across the network by analyzing:
    - Cross-segment connections
    - Credential usage patterns
    - Beaconing between hosts
    - Port scanning / enumeration
    - Kill chain progression
    """

    def __init__(self):
        self._lock = threading.Lock()
        self._hosts: dict[str, HostProfile] = {}
        self._alerts: list[MovementAlert] = []
        self._alert_counter = 0
        self._max_alerts = 5000

        # Detection thresholds
        self._scan_threshold = 5          # unique ports to flag as scanning
        self._beacon_interval = 30.0      # seconds: expected beacon interval
        self._beacon_tolerance = 0.25     # 25% jitter tolerance
        self._lateral_threshold = 3       # unique internal hosts to flag
        self._credential_burst = 3        # credential attempts in window
        self._credential_window = 60.0    # seconds

        # Statistics
        self._stats = {
            "packets_analyzed": 0,
            "connections_tracked": 0,
            "hosts_profiled": 0,
            "alerts_generated": 0,
            "lateral_movements_detected": 0,
            "port_scans_detected": 0,
            "beacons_detected": 0,
            "credential_attacks_detected": 0,
            "kill_chains_detected": 0,
        }

    #  Main Entry Point 

    def analyze_packet(
        self,
        src_ip: str, dst_ip: str,
        src_port: int, dst_port: int,
        protocol: str, length: int,
        payload_preview: str = "",
        is_suspicious: bool = False,
        threat_score: float = 0.0,
    ) -> list[MovementAlert]:
        """
        Analyze a single packet for lateral movement indicators.
        Returns a list of alerts if movement is detected.
        """
        self._stats["packets_analyzed"] += 1
        now = time.time()
        alerts = []

        is_outbound = self._is_outbound(src_ip, dst_ip)
        is_internal = self._is_internal(dst_ip)
        is_cross_segment = self._is_cross_segment(src_ip, dst_ip)

        # Create connection record
        conn = Connection(
            src_ip=src_ip, dst_ip=dst_ip,
            dst_port=dst_port, protocol=protocol,
            timestamp=now, length=length,
            payload_preview=payload_preview,
        )

        with self._lock:
            # Profile source host
            if src_ip not in self._hosts:
                self._hosts[src_ip] = HostProfile(ip=src_ip, first_seen=now)
            self._hosts[src_ip].add_connection(conn, is_outbound=True)
            self._stats["hosts_profiled"] = len(self._hosts)

            # Profile destination host if internal
            if is_internal and dst_ip not in self._hosts:
                self._hosts[dst_ip] = HostProfile(ip=dst_ip, first_seen=now)
            if is_internal:
                self._hosts[dst_ip].add_connection(conn, is_outbound=False)

            self._stats["connections_tracked"] += 1

            #  Detection Pass 1: Credential-based lateral movement 
            if dst_port in CREDENTIAL_PORTS and is_internal and src_ip != dst_ip:
                service_name, service_desc = CREDENTIAL_PORTS[dst_port]
                cred_evt = CredentialEvent(
                    src_ip=src_ip, dst_ip=dst_ip,
                    port=dst_port, service=service_name,
                    timestamp=now,
                )
                self._hosts[src_ip].add_credential_event(cred_evt)

                # Check for pass-the-hash patterns
                pth_alert = self._detect_pass_the_hash(src_ip, dst_ip, dst_port, now)
                if pth_alert:
                    alerts.append(pth_alert)

                # Check for credential harvesting patterns
                harvest_alert = self._detect_credential_harvest(src_ip, now)
                if harvest_alert:
                    alerts.append(harvest_alert)

            #  Detection Pass 2: Port scanning / enumeration 
            if dst_port in SCANNING_PORTS and is_internal:
                self._hosts[src_ip].ports_scanned.add(dst_port)
                scan_alert = self._detect_port_scanning(src_ip, now)
                if scan_alert:
                    alerts.append(scan_alert)

            #  Detection Pass 3: Cross-segment lateral movement 
            if is_cross_segment and is_internal:
                host = self._hosts.get(src_ip)
                if host and len(host.internal_targets) >= self._lateral_threshold:
                    move_alert = self._detect_lateral_movement(src_ip, dst_ip, dst_port, now)
                    if move_alert:
                        alerts.append(move_alert)

            #  Detection Pass 4: Beaconing detection 
            host = self._hosts.get(src_ip)
            if host and dst_port not in (53, 80, 443):  # skip common background
                beacon_alert = self._detect_beaconing(src_ip, dst_ip, now)
                if beacon_alert:
                    alerts.append(beacon_alert)

            #  Detection Pass 5: Kill chain progression 
            chain_alert = self._detect_kill_chain(src_ip, now)
            if chain_alert:
                alerts.append(chain_alert)

            # Store alerts
            for alert in alerts:
                if len(self._alerts) >= self._max_alerts:
                    self._alerts.pop(0)
                self._alerts.append(alert)
                self._stats["alerts_generated"] += 1

        return alerts

    #  Detection Algorithms 

    def _detect_port_scanning(self, src_ip: str, now: float) -> Optional[MovementAlert]:
        """Detect port scanning when a host probes many internal ports."""
        host = self._hosts.get(src_ip)
        if not host:
            return None

        unique_ports = len(host.ports_scanned)
        if unique_ports < self._scan_threshold:
            return None

        # Avoid duplicate alerts
        recent = [a for a in self._alerts
                  if a.src_ip == src_ip
                  and a.pattern == MovementPattern.PORT_SCAN
                  and now - a.timestamp < 30]
        if recent:
            return None

        self._stats["port_scans_detected"] += 1
        self._alert_counter += 1

        scanned = sorted(host.ports_scanned)
        target_count = len(host.internal_targets)
        severity = Severity.HIGH if unique_ports >= 10 else Severity.MEDIUM

        return MovementAlert(
            alert_id=f"LM-{self._alert_counter:06d}",
            timestamp=now,
            pattern=MovementPattern.PORT_SCAN,
            severity=severity,
            title=f"Port Scanning Detected: {src_ip} probed {unique_ports} ports across {target_count} hosts",
            description=(
                f"Host {src_ip} has probed {unique_ports} unique ports on the internal network "
                f"across {target_count} different hosts within the monitoring window. "
                f"Scanned ports: {', '.join(str(p) for p in scanned[:15])}. "
                f"This indicates network reconnaissance / service enumeration "
                f"consistent with lateral movement preparation."
            ),
            src_ip=src_ip,
            dst_ip="multiple",
            dst_port=0,
            service="port_scan",
            mitre_technique=MITRE_TECHNIQUES["port_scan"][1],
            mitre_id=MITRE_TECHNIQUES["port_scan"][0],
            kill_chain_stage="reconnaissance",
            evidence=[
                f"{unique_ports} unique ports scanned on internal network",
                f"{target_count} unique internal hosts targeted",
                f"Ports probed: {', '.join(str(p) for p in scanned[:20])}",
                f"Scan window: {now - host.first_seen:.0f}s",
            ],
            recommended_actions=[
                f"Isolate host {src_ip} immediately — it is enumerating the network.",
                "Check for signs of compromise (unusual processes, scheduled tasks).",
                "Review authentication logs for the source host.",
                "Block the source IP at the network boundary if confirmed malicious.",
            ],
            risk_score=min(1.0, unique_ports / 15.0),
        )

    def _detect_lateral_movement(self, src_ip: str, dst_ip: str, dst_port: int, now: float) -> Optional[MovementAlert]:
        """Detect lateral movement when a host connects to many internal targets."""
        host = self._hosts.get(src_ip)
        if not host:
            return None

        unique_targets = len(host.internal_targets)
        if unique_targets < self._lateral_threshold:
            return None

        # Avoid duplicate alerts (but allow new ones every 30s)
        recent = [a for a in self._alerts
                  if a.src_ip == src_ip
                  and a.pattern in (MovementPattern.RDP_MOVEMENT, MovementPattern.SSH_MOVEMENT,
                                    MovementPattern.SMB_MOVEMENT, MovementPattern.WINRM_MOVEMENT,
                                    MovementPattern.ANOMALOUS_CONNECTION)
                  and now - a.timestamp < 30]
        if recent:
            return None

        self._stats["lateral_movements_detected"] += 1
        self._alert_counter += 1

        service_name = CREDENTIAL_PORTS.get(dst_port, ("unknown", "Unknown service"))[0] if dst_port in CREDENTIAL_PORTS else "unknown"
        target_list = sorted(host.internal_targets)[:10]

        # Determine the movement pattern based on port
        if dst_port in (3389,):
            pattern = MovementPattern.RDP_MOVEMENT
            mitre_key = "rdp_lateral"
        elif dst_port in (22,):
            pattern = MovementPattern.SSH_MOVEMENT
            mitre_key = "ssh_lateral"
        elif dst_port in (445, 139):
            pattern = MovementPattern.SMB_MOVEMENT
            mitre_key = "smb_lateral"
        elif dst_port in (5985, 5986):
            pattern = MovementPattern.WINRM_MOVEMENT
            mitre_key = "winrm_lateral"
        elif dst_port in (135,):
            pattern = MovementPattern.DCOM_MOVEMENT
            mitre_key = "dcom_lateral"
        else:
            pattern = MovementPattern.ANOMALOUS_CONNECTION
            mitre_key = "beaconing"

        severity = Severity.CRITICAL if unique_targets >= 5 else Severity.HIGH

        return MovementAlert(
            alert_id=f"LM-{self._alert_counter:06d}",
            timestamp=now,
            pattern=pattern,
            severity=severity,
            title=f"Lateral Movement: {src_ip} accessed {unique_targets} internal hosts via {service_name}",
            description=(
                f"Host {src_ip} has established connections to {unique_targets} unique internal hosts "
                f"using {service_name} (port {dst_port}). Targets include: "
                f"{', '.join(target_list)}. "
                f"This pattern is consistent with lateral movement — an adversary moving "
                f"through the network after initial compromise."
            ),
            src_ip=src_ip,
            dst_ip=dst_ip,
            dst_port=dst_port,
            service=service_name,
            mitre_technique=MITRE_TECHNIQUES[mitre_key][1],
            mitre_id=MITRE_TECHNIQUES[mitre_key][0],
            kill_chain_stage="lateral_movement",
            evidence=[
                f"{unique_targets} unique internal hosts accessed via {service_name}",
                f"Primary target: {dst_ip}:{dst_port}",
                f"Host connections: {host.total_connections}",
                f"Internal targets: {', '.join(target_list)}",
                f"All ports used: {', '.join(str(p) for p in sorted(host.ports_used.keys()))}",
            ],
            recommended_actions=[
                f"CRITICAL: Isolate {src_ip} from the network immediately.",
                f"Reset credentials for all accounts used on {src_ip}.",
                "Hunt for IOCs across all {unique_targets} targeted hosts.",
                f"Review authentication logs for {service_name} sessions from {src_ip}.",
                "Check for persistence mechanisms (scheduled tasks, registry, services).",
            ],
            risk_score=min(1.0, unique_targets / 5.0),
        )

    def _detect_beaconing(self, src_ip: str, dst_ip: str, now: float) -> Optional[MovementAlert]:
        """Detect regular beaconing between two internal hosts."""
        host = self._hosts.get(src_ip)
        if not host:
            return None

        # Need at least 10 connections to this destination
        count = host.connections_to.get(dst_ip, 0)
        if count < 10:
            return None

        # Check timing regularity
        times = sorted(host.connection_times[-50:])
        if len(times) < 10:
            return None

        intervals = [times[i+1] - times[i] for i in range(len(times) - 1)]
        if not intervals:
            return None

        avg_interval = sum(intervals) / len(intervals)
        if avg_interval == 0:
            return None

        variance = sum((i - avg_interval) ** 2 for i in intervals) / len(intervals)
        std_dev = variance ** 0.5
        jitter_ratio = std_dev / avg_interval if avg_interval > 0 else 1.0

        # Low jitter = beaconing
        if jitter_ratio > 0.4:
            return None

        # Avoid duplicate alerts
        pair_key = f"{src_ip}->{dst_ip}"
        recent = [a for a in self._alerts
                  if a.src_ip == src_ip and a.dst_ip == dst_ip
                  and a.pattern == MovementPattern.BEACONING
                  and now - a.timestamp < 60]
        if recent:
            return None

        self._stats["beacons_detected"] += 1
        self._alert_counter += 1

        severity = Severity.HIGH if jitter_ratio < 0.1 else Severity.MEDIUM

        return MovementAlert(
            alert_id=f"LM-{self._alert_counter:06d}",
            timestamp=now,
            pattern=MovementPattern.BEACONING,
            severity=severity,
            title=f"C2 Beacon Detected: {src_ip} -> {dst_ip} ({avg_interval:.1f}s interval, {jitter_ratio:.0%} jitter)",
            description=(
                f"Host {src_ip} is communicating with {dst_ip} at regular intervals "
                f"(avg {avg_interval:.1f}s, jitter {jitter_ratio:.0%}) over {count} connections. "
                f"Low-jitter periodic communication is a strong indicator of command-and-control "
                f"beaconing, commonly used by Cobalt Strike, Empire, and other C2 frameworks."
            ),
            src_ip=src_ip,
            dst_ip=dst_ip,
            dst_port=0,
            service="c2_beacon",
            mitre_technique=MITRE_TECHNIQUES["beaconing"][1],
            mitre_id=MITRE_TECHNIQUES["beaconing"][0],
            kill_chain_stage="command_and_control",
            evidence=[
                f"{count} connections to {dst_ip}",
                f"Average interval: {avg_interval:.2f}s",
                f"Jitter ratio: {jitter_ratio:.1%}",
                f"Standard deviation: {std_dev:.3f}s",
                f"Connection times analyzed: {len(times)}",
            ],
            recommended_actions=[
                f"Block communication between {src_ip} and {dst_ip} at the firewall.",
                f"Inspect {src_ip} for C2 implants (Cobalt Strike, Sliver, Brute Ratel).",
                f"Full packet capture on {dst_ip} for forensic analysis.",
                "Update threat intel with the C2 IP/domain.",
            ],
            risk_score=min(1.0, max(0.5, 1.0 - jitter_ratio)),
        )

    def _detect_pass_the_hash(self, src_ip: str, dst_ip: str, port: int, now: float) -> Optional[MovementAlert]:
        """Detect pass-the-hash / pass-the-ticket indicators."""
        host = self._hosts.get(src_ip)
        if not host:
            return None

        # Multiple credential events to different hosts in short time
        window_events = [e for e in host.credential_events
                         if now - e.timestamp < self._credential_window]
        unique_targets = set(e.dst_ip for e in window_events)
        if len(unique_targets) < self._credential_burst:
            return None

        # Avoid duplicate alerts
        recent = [a for a in self._alerts
                  if a.src_ip == src_ip
                  and a.pattern == MovementPattern.PASS_THE_HASH
                  and now - a.timestamp < 60]
        if recent:
            return None

        self._stats["credential_attacks_detected"] += 1
        self._alert_counter += 1

        services = set(e.service for e in window_events)
        target_list = sorted(unique_targets)[:10]

        return MovementAlert(
            alert_id=f"LM-{self._alert_counter:06d}",
            timestamp=now,
            pattern=MovementPattern.PASS_THE_HASH,
            severity=Severity.CRITICAL,
            title=f"Pass-the-Hash Detected: {src_ip} authenticated to {len(unique_targets)} hosts in {self._credential_window:.0f}s",
            description=(
                f"Host {src_ip} performed credential-based access to {len(unique_targets)} "
                f"different hosts ({', '.join(target_list)}) within {self._credential_window:.0f} seconds "
                f"using services: {', '.join(services)}. "
                f"Rapid authentication across multiple hosts is a hallmark of "
                f"pass-the-hash or pass-the-ticket attacks."
            ),
            src_ip=src_ip,
            dst_ip=dst_ip,
            dst_port=port,
            service=", ".join(services),
            mitre_technique=MITRE_TECHNIQUES["pass_the_hash"][1],
            mitre_id=MITRE_TECHNIQUES["pass_the_hash"][0],
            kill_chain_stage="credential_access",
            evidence=[
                f"{len(unique_targets)} hosts authenticated in {self._credential_window:.0f}s",
                f"Services used: {', '.join(services)}",
                f"Target hosts: {', '.join(target_list)}",
                f"Authentication events: {len(window_events)}",
            ],
            recommended_actions=[
                f"CRITICAL: Isolate {src_ip} — confirmed credential attack.",
                "Force password reset for ALL accounts accessed from this host.",
                "Check for Kerberoasting / AS-REP roasting indicators.",
                "Review domain controller authentication logs.",
                "Enable protected users group for privileged accounts.",
            ],
            risk_score=min(1.0, len(unique_targets) / 5.0 + 0.3),
        )

    def _detect_credential_harvest(self, src_ip: str, now: float) -> Optional[MovementAlert]:
        """Detect credential harvesting patterns (SMB to many hosts)."""
        host = self._hosts.get(src_ip)
        if not host:
            return None

        # Check for SMB connections to many unique hosts (LSASS/sam.hive access)
        smb_targets = set()
        for evt in host.credential_events[-50:]:
            if evt.service == "SMB":
                smb_targets.add(evt.dst_ip)

        if len(smb_targets) < 4:
            return None

        recent = [a for a in self._alerts
                  if a.src_ip == src_ip
                  and a.pattern == MovementPattern.CREDENTIAL_HARVEST
                  and now - a.timestamp < 60]
        if recent:
            return None

        self._alert_counter += 1

        return MovementAlert(
            alert_id=f"LM-{self._alert_counter:06d}",
            timestamp=now,
            pattern=MovementPattern.CREDENTIAL_HARVEST,
            severity=Severity.CRITICAL,
            title=f"Credential Harvesting: {src_ip} accessed SMB shares on {len(smb_targets)} hosts",
            description=(
                f"Host {src_ip} accessed SMB shares on {len(smb_targets)} unique hosts. "
                f"This pattern suggests mass credential harvesting via LSASS dumping, "
                f"NTDS.dit extraction, or SYSVOL harvesting."
            ),
            src_ip=src_ip,
            dst_ip="multiple",
            dst_port=445,
            service="SMB",
            mitre_technique=MITRE_TECHNIQUES["credential_harvest"][1],
            mitre_id=MITRE_TECHNIQUES["credential_harvest"][0],
            kill_chain_stage="credential_access",
            evidence=[
                f"{len(smb_targets)} SMB shares accessed",
                f"Targets: {', '.join(sorted(smb_targets)[:10])}",
            ],
            recommended_actions=[
                f"Isolate {src_ip} immediately.",
                "Reset all domain credentials.",
                "Check for NTDS.dit extraction, LSASS access, or SAM dump tools.",
                "Enable LSA protection on all domain-joined hosts.",
            ],
            risk_score=0.9,
        )

    def _detect_kill_chain(self, src_ip: str, now: float) -> Optional[MovementAlert]:
        """Detect kill chain progression: recon -> lateral -> escalate."""
        host = self._hosts.get(src_ip)
        if not host:
            return None

        # Stage detection
        has_scanning = len(host.ports_scanned) >= self._scan_threshold
        has_lateral = len(host.internal_targets) >= self._lateral_threshold
        has_cred_access = len(host.credential_events) >= self._credential_burst

        # Need at least 2 stages to infer kill chain
        stages = sum([has_scanning, has_lateral, has_cred_access])
        if stages < 2:
            return None

        recent = [a for a in self._alerts
                  if a.src_ip == src_ip
                  and a.pattern == MovementPattern.CHAIN_DETECTED
                  and now - a.timestamp < 120]
        if recent:
            return None

        self._stats["kill_chains_detected"] += 1
        self._alert_counter += 1

        stage_names = []
        if has_scanning:
            stage_names.append("RECONNAISSANCE (port scanning)")
        if has_lateral:
            stage_names.append("LATERAL MOVEMENT (multi-host access)")
        if has_cred_access:
            stage_names.append("CREDENTIAL ACCESS (multi-host auth)")

        severity = Severity.CRITICAL if stages >= 3 else Severity.HIGH

        return MovementAlert(
            alert_id=f"LM-{self._alert_counter:06d}",
            timestamp=now,
            pattern=MovementPattern.CHAIN_DETECTED,
            severity=severity,
            title=f"Kill Chain Progression: {src_ip} — {stages}/3 stages detected",
            description=(
                f"Host {src_ip} is progressing through the attack kill chain. "
                f"Detected stages: {', '.join(stage_names)}. "
                f"The host has scanned {len(host.ports_scanned)} ports, "
                f"accessed {len(host.internal_targets)} internal hosts, and "
                f"performed {len(host.credential_events)} credential operations. "
                f"This indicates an active, escalating compromise."
            ),
            src_ip=src_ip,
            dst_ip="multiple",
            dst_port=0,
            service="kill_chain",
            mitre_technique="Multiple techniques detected",
            mitre_id="T1200",
            kill_chain_stage="escalation",
            evidence=[
                f"Stages detected: {stages}/3 — {', '.join(stage_names)}",
                f"Ports scanned: {len(host.ports_scanned)}",
                f"Internal targets: {len(host.internal_targets)}",
                f"Credential events: {len(host.credential_events)}",
                f"Unique services: {', '.join(host.unique_services_accessed)}",
                f"Time active: {now - host.first_seen:.0f}s",
            ],
            recommended_actions=[
                f"EMERGENCY: Isolate {src_ip} from all network segments NOW.",
                "Assume the host is fully compromised — rebuild, don't patch.",
                "Reset ALL credentials used or stored on this host.",
                "Hunt for indicators across all {host.internal_targets} contacted hosts.",
                "Engage incident response team — this is an active breach.",
            ],
            risk_score=1.0,
        )

    #  Utility Methods 

    @staticmethod
    def _is_outbound(src_ip: str, dst_ip: str) -> bool:
        """Determine if the connection is outbound from src to dst."""
        return src_ip.startswith("192.168.") and not dst_ip.startswith("192.168.")

    @staticmethod
    def _is_internal(ip: str) -> bool:
        return ip.startswith("10.") or ip.startswith("192.168.") or ip.startswith("172.")

    def _is_cross_segment(self, src_ip: str, dst_ip: str) -> bool:
        """Check if connection crosses /24 subnets."""
        if not (self._is_internal(src_ip) and self._is_internal(dst_ip)):
            return False
        src_subnet = ".".join(src_ip.split(".")[:3])
        dst_subnet = ".".join(dst_ip.split(".")[:3])
        return src_subnet != dst_subnet

    #  API Methods 

    def get_alerts(self, limit: int = 50, severity: str = "", pattern: str = "") -> list[dict]:
        """Get lateral movement alerts."""
        with self._lock:
            filtered = list(self._alerts)
        if severity:
            filtered = [a for a in filtered if a.severity.value == severity]
        if pattern:
            filtered = [a for a in filtered if a.pattern.value == pattern]
        filtered.sort(key=lambda a: a.timestamp, reverse=True)
        return [self._alert_to_dict(a) for a in filtered[:limit]]

    def get_host_profiles(self) -> list[dict]:
        """Get all host profiles with lateral movement indicators."""
        with self._lock:
            profiles = []
            for ip, host in self._hosts.items():
                if host.total_connections == 0:
                    continue
                risk = self._calculate_host_risk(host)
                profiles.append({
                    "ip": ip,
                    "first_seen": host.first_seen,
                    "last_seen": host.last_seen,
                    "total_connections": host.total_connections,
                    "unique_targets": len(host.connections_to),
                    "unique_sources": len(host.connections_from),
                    "internal_targets": len(host.internal_targets),
                    "ports_used": len(host.ports_used),
                    "ports_scanned": len(host.ports_scanned),
                    "credential_events": len(host.credential_events),
                    "unique_services": list(host.unique_services_accessed),
                    "risk_score": risk,
                    "indicators": self._get_host_indicators(host),
                })
            profiles.sort(key=lambda p: p["risk_score"], reverse=True)
            return profiles

    def get_connection_matrix(self) -> dict:
        """Get the src->dst connection matrix for visualization."""
        with self._lock:
            edges = defaultdict(lambda: {"count": 0, "bytes": 0, "ports": set()})
            for ip, host in self._hosts.items():
                for dst, count in host.connections_to.items():
                    key = f"{ip}->{dst}"
                    edges[key]["count"] += count
            return {
                "nodes": list(self._hosts.keys()),
                "edges": {k: {"count": v["count"], "ports": list(v["ports"])}
                          for k, v in edges.items()},
            }

    def get_stats(self) -> dict:
        """Get detector statistics."""
        with self._lock:
            stats = dict(self._stats)
            stats["active_hosts"] = len([h for h in self._hosts.values()
                                          if h.total_connections > 0])
            stats["high_risk_hosts"] = len([h for h in self._hosts.values()
                                             if self._calculate_host_risk(h) >= 0.7])
            stats["total_alerts"] = len(self._alerts)
            severity_dist = defaultdict(int)
            for a in self._alerts:
                severity_dist[a.severity.value] += 1
            stats["alert_severity_distribution"] = dict(severity_dist)
            pattern_dist = defaultdict(int)
            for a in self._alerts:
                pattern_dist[a.pattern.value] += 1
            stats["alert_pattern_distribution"] = dict(pattern_dist)
            return stats

    def _calculate_host_risk(self, host: HostProfile) -> float:
        """Calculate risk score for a host based on observed behaviors."""
        risk = 0.0

        # Port scanning contribution
        if host.ports_scanned:
            risk += min(0.25, len(host.ports_scanned) / 15.0 * 0.25)

        # Lateral movement contribution
        if host.internal_targets:
            risk += min(0.30, len(host.internal_targets) / 5.0 * 0.30)

        # Credential access contribution
        if host.credential_events:
            risk += min(0.25, len(host.credential_events) / 10.0 * 0.25)

        # Multi-service usage (normalized)
        if len(host.unique_services_accessed) >= 3:
            risk += 0.10

        # High connection volume
        if host.total_connections > 100:
            risk += 0.10

        return min(1.0, risk)

    def _get_host_indicators(self, host: HostProfile) -> list[str]:
        """Get a list of IOC strings for a host."""
        indicators = []
        if host.ports_scanned:
            indicators.append(f"Scanned {len(host.ports_scanned)} internal ports")
        if len(host.internal_targets) >= 3:
            indicators.append(f"Accessed {len(host.internal_targets)} internal hosts")
        if host.credential_events:
            targets = set(e.dst_ip for e in host.credential_events)
            indicators.append(f"Credential access to {len(targets)} hosts")
        if len(host.unique_services_accessed) >= 3:
            indicators.append(f"Used {len(host.unique_services_accessed)} different services: {', '.join(host.unique_services_accessed)}")
        return indicators

    @staticmethod
    def _alert_to_dict(alert: MovementAlert) -> dict:
        return {
            "alert_id": alert.alert_id,
            "timestamp": alert.timestamp,
            "pattern": alert.pattern.value,
            "severity": alert.severity.value,
            "title": alert.title,
            "description": alert.description,
            "src_ip": alert.src_ip,
            "dst_ip": alert.dst_ip,
            "dst_port": alert.dst_port,
            "service": alert.service,
            "mitre_technique": alert.mitre_technique,
            "mitre_id": alert.mitre_id,
            "kill_chain_stage": alert.kill_chain_stage,
            "evidence": alert.evidence,
            "recommended_actions": alert.recommended_actions,
            "risk_score": alert.risk_score,
        }


#  Module-level singleton 
lateral_detector = LateralMovementDetector()
