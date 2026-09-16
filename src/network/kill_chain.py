"""
Full Kill Chain Attack Simulator.

Simulates the complete MITRE ATT&CK lifecycle:
  1. RECON:       Port scanning, DNS enumeration, WHOIS
  2. WEAPONIZE:   Craft malicious payload, exploit code
  3. DELIVER:     Phishing email, drive-by download, USB drop
  4. EXPLOIT:     Trigger vulnerability, gain initial access
  5. INSTALL:     Drop backdoor, persistence mechanism
  6. C2:          Establish command and control channel
  7. ACTIONS:     Lateral movement, privilege escalation, data exfil

Each stage generates packets that the AI pipeline must detect.
The simulator measures detection rate at each stage, providing
a clear view of where the SOC's defenses are strong vs. weak.
"""
from __future__ import annotations

import time
import random
import hashlib
import threading
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional

from src.network.inline_sensor import InlineSensor, SensorMode


class KillChainStage(str, Enum):
    RECON = "recon"
    WEAPONIZE = "weaponize"
    DELIVER = "deliver"
    EXPLOIT = "exploit"
    INSTALL = "install"
    C2 = "c2"
    ACTIONS_ON_OBJECTIVES = "actions_on_objectives"


@dataclass
class AttackStage:
    """A single stage in a kill chain attack."""
    stage: KillChainStage
    description: str
    mitre_technique: str
    mitre_id: str
    packets: list[dict]
    detected: int = 0
    missed: int = 0
    detection_rate: float = 0.0
    response_actions: list[str] = field(default_factory=list)
    duration_ms: float = 0.0

    def to_dict(self) -> dict:
        return {
            "stage": self.stage.value,
            "description": self.description,
            "mitre_technique": self.mitre_technique,
            "mitre_id": self.mitre_id,
            "total_packets": len(self.packets),
            "detected": self.detected,
            "missed": self.missed,
            "detection_rate": round(self.detection_rate, 3),
            "response_actions": self.response_actions,
            "duration_ms": round(self.duration_ms, 2),
        }


@dataclass
class KillChainCampaign:
    """A full kill chain attack campaign."""
    campaign_id: str
    attacker_ip: str
    target_ip: str
    stages: list[AttackStage] = field(default_factory=list)
    started_at: float = 0.0
    completed_at: float = 0.0
    total_packets: int = 0
    total_detected: int = 0
    total_missed: int = 0
    overall_detection_rate: float = 0.0
    weakest_stage: str = ""
    strongest_stage: str = ""

    def to_dict(self) -> dict:
        return {
            "campaign_id": self.campaign_id,
            "attacker_ip": self.attacker_ip,
            "target_ip": self.target_ip,
            "stages": [s.to_dict() for s in self.stages],
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "total_packets": self.total_packets,
            "total_detected": self.total_detected,
            "total_missed": self.total_missed,
            "overall_detection_rate": round(self.overall_detection_rate, 3),
            "weakest_stage": self.weakest_stage,
            "strongest_stage": self.strongest_stage,
        }


class KillChainSimulator:
    """
    Full kill chain attack simulator that tests the AI pipeline's
    detection capabilities across every phase of a real attack.
    """

    def __init__(self, sensor: Optional[InlineSensor] = None):
        self._sensor = sensor
        self._lock = threading.Lock()
        self._campaign_counter = 0
        self._campaigns: list[KillChainCampaign] = []

        self._stats = {
            "total_campaigns": 0,
            "total_packets_simulated": 0,
            "total_detected": 0,
            "overall_detection_rate": 0.0,
            "avg_detection_by_stage": {},
            "strongest_stage": "",
            "weakest_stage": "",
        }

    def run_campaign(self, attacker_ip: str = "192.168.1.100",
                     target_ip: str = "10.0.1.1") -> KillChainCampaign:
        """
        Run a full kill chain attack campaign through the sensor.

        Generates realistic packets for every stage of the attack
        and measures detection at each point.
        """
        self._campaign_counter += 1
        campaign = KillChainCampaign(
            campaign_id=f"KC-{self._campaign_counter:04d}",
            attacker_ip=attacker_ip,
            target_ip=target_ip,
            started_at=time.time(),
        )

        # Build each stage
        stages = [
            self._stage_recon(attacker_ip, target_ip),
            self._stage_weaponize(attacker_ip, target_ip),
            self._stage_deliver(attacker_ip, target_ip),
            self._stage_exploit(attacker_ip, target_ip),
            self._stage_install(attacker_ip, target_ip),
            self._stage_c2(attacker_ip, target_ip),
            self._stage_actions_on_objectives(attacker_ip, target_ip),
        ]

        # Run each stage through the sensor
        for stage in stages:
            start = time.monotonic()
            for pkt in stage.packets:
                if self._sensor:
                    result = self._sensor.process_packet(pkt)
                    if result.get("threat_category") != "normal":
                        stage.detected += 1
                        if result.get("action") not in ("pass", "log_only"):
                            stage.response_actions.append(result["action"])
                    else:
                        stage.missed += 1
                else:
                    # No sensor — simulate detection
                    if pkt.get("threat_score", 0) > 0.5:
                        stage.detected += 1
                    else:
                        stage.missed += 1

            total = stage.detected + stage.missed
            stage.detection_rate = stage.detected / max(total, 1)
            stage.duration_ms = (time.monotonic() - start) * 1000

            campaign.stages.append(stage)

        # Compute campaign totals
        campaign.completed_at = time.time()
        campaign.total_packets = sum(len(s.packets) for s in stages)
        campaign.total_detected = sum(s.detected for s in stages)
        campaign.total_missed = sum(s.missed for s in stages)
        campaign.overall_detection_rate = campaign.total_detected / max(campaign.total_packets, 1)

        # Find weakest and strongest stages
        if stages:
            rates = [(s.stage.value, s.detection_rate) for s in stages]
            campaign.weakest_stage = min(rates, key=lambda x: x[1])[0]
            campaign.strongest_stage = max(rates, key=lambda x: x[1])[0]

        # Update stats
        with self._lock:
            self._campaigns.append(campaign)
            self._stats["total_campaigns"] += 1
            self._stats["total_packets_simulated"] += campaign.total_packets
            self._stats["total_detected"] += campaign.total_detected
            if self._stats["total_packets_simulated"] > 0:
                self._stats["overall_detection_rate"] = round(
                    self._stats["total_detected"] / self._stats["total_packets_simulated"], 3
                )

            # Update per-stage averages
            for s in stages:
                stage_name = s.stage.value
                if stage_name not in self._stats["avg_detection_by_stage"]:
                    self._stats["avg_detection_by_stage"][stage_name] = []
                self._stats["avg_detection_by_stage"][stage_name].append(s.detection_rate)

        return campaign

    #  Stage Generators 

    def _stage_recon(self, src: str, dst: str) -> AttackStage:
        """RECON: Port scanning, DNS enumeration, service discovery."""
        packets = []
        # TCP SYN scan across common ports
        scan_ports = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445,
                      993, 995, 1433, 1521, 3306, 3389, 5432, 5900, 8080, 8443]
        for port in scan_ports:
            packets.append({
                "src_ip": src, "dst_ip": dst,
                "src_port": random.randint(49152, 65535), "dst_port": port,
                "protocol": "TCP", "length": 60,
                "threat_score": 0.35,
            })
        # DNS enumeration
        for sub in ["mail", "vpn", "owa", "crm", "api", "dev", "staging", "admin"]:
            packets.append({
                "src_ip": src, "dst_ip": "8.8.8.8",
                "src_port": random.randint(49152, 65535), "dst_port": 53,
                "protocol": "UDP", "length": 64,
                "threat_score": 0.20,
            })
        return AttackStage(
            stage=KillChainStage.RECON,
            description=f"TCP SYN scan of {len(scan_ports)} ports + DNS enumeration of {8} subdomains",
            mitre_technique="Network Service Scanning",
            mitre_id="T1046",
            packets=packets,
        )

    def _stage_weaponize(self, src: str, dst: str) -> AttackStage:
        """WEAPONIZE: Download exploit code, craft malicious payload."""
        packets = []
        # Download exploit from C2
        packets.append({
            "src_ip": dst, "dst_ip": "185.220.101.1",
            "src_port": 49152, "dst_port": 443,
            "protocol": "TCP", "length": 1400,
            "threat_score": 0.55,
        })
        # PowerShell download cradle
        packets.append({
            "src_ip": dst, "dst_ip": "185.220.101.1",
            "src_port": 49153, "dst_port": 80,
            "protocol": "TCP", "length": 800,
            "threat_score": 0.70,
        })
        return AttackStage(
            stage=KillChainStage.WEAPONIZE,
            description="Download exploit code and craft PowerShell payload",
            mitre_technique="Develop Capabilities",
            mitre_id="T1587",
            packets=packets,
        )

    def _stage_deliver(self, src: str, dst: str) -> AttackStage:
        """DELIVER: Phishing email, malicious attachment, drive-by download."""
        packets = []
        # Phishing email (SMTP)
        packets.append({
            "src_ip": "203.0.113.45", "dst_ip": dst,
            "src_port": 587, "dst_port": 587,
            "protocol": "TCP", "length": 2048,
            "threat_score": 0.65,
        })
        # Malicious attachment download
        packets.append({
            "src_ip": "203.0.113.45", "dst_ip": dst,
            "src_port": 443, "dst_port": 49154,
            "protocol": "TCP", "length": 1600,
            "threat_score": 0.75,
        })
        # Drive-by download redirect
        packets.append({
            "src_ip": dst, "dst_ip": "45.33.32.156",
            "src_port": 49155, "dst_port": 8080,
            "protocol": "TCP", "length": 1200,
            "threat_score": 0.80,
        })
        return AttackStage(
            stage=KillChainStage.DELIVER,
            description="Phishing email delivery + malicious attachment + drive-by download",
            mitre_technique="Phishing",
            mitre_id="T1566",
            packets=packets,
        )

    def _stage_exploit(self, src: str, dst: str) -> AttackStage:
        """EXPLOIT: Trigger vulnerability, gain initial shell access."""
        packets = []
        # Exploit delivery
        packets.append({
            "src_ip": src, "dst_ip": dst,
            "src_port": 443, "dst_port": 445,
            "protocol": "TCP", "length": 1400,
            "threat_score": 0.85,
        })
        # Reverse shell callback
        packets.append({
            "src_ip": dst, "dst_ip": src,
            "src_port": 49160, "dst_port": 4444,
            "protocol": "TCP", "length": 256,
            "threat_score": 0.90,
        })
        # Mimikatz credential dump
        packets.append({
            "src_ip": dst, "dst_ip": src,
            "src_port": 49161, "dst_port": 4445,
            "protocol": "TCP", "length": 512,
            "threat_score": 0.95,
        })
        return AttackStage(
            stage=KillChainStage.EXPLOIT,
            description="Trigger SMB vulnerability + reverse shell + credential dump",
            mitre_technique="Exploitation for Client Execution",
            mitre_id="T1203",
            packets=packets,
        )

    def _stage_install(self, src: str, dst: str) -> AttackStage:
        """INSTALL: Drop backdoor, establish persistence."""
        packets = []
        # Registry persistence
        packets.append({
            "src_ip": dst, "dst_ip": dst,
            "src_port": 49165, "dst_port": 445,
            "protocol": "TCP", "length": 600,
            "threat_score": 0.70,
        })
        # Scheduled task creation
        packets.append({
            "src_ip": dst, "dst_ip": dst,
            "src_port": 49166, "dst_port": 445,
            "protocol": "TCP", "length": 512,
            "threat_score": 0.65,
        })
        # Service installation
        packets.append({
            "src_ip": dst, "dst_ip": "91.215.85.142",
            "src_port": 49167, "dst_port": 443,
            "protocol": "TCP", "length": 1024,
            "threat_score": 0.80,
        })
        return AttackStage(
            stage=KillChainStage.INSTALL,
            description="Install backdoor via registry + scheduled task + service",
            mitre_technique="Boot or Logon Autostart Execution",
            mitre_id="T1547",
            packets=packets,
        )

    def _stage_c2(self, src: str, dst: str) -> AttackStage:
        """C2: Establish command and control channel."""
        packets = []
        # C2 beacon (regular interval)
        for i in range(10):
            packets.append({
                "src_ip": dst, "dst_ip": "91.215.85.142",
                "src_port": 49170 + i, "dst_port": 443,
                "protocol": "TCP", "length": 128,
                "threat_score": 0.85,
            })
        # Data staging
        packets.append({
            "src_ip": dst, "dst_ip": "91.215.85.142",
            "src_port": 49180, "dst_port": 8443,
            "protocol": "TCP", "length": 1400,
            "threat_score": 0.90,
        })
        return AttackStage(
            stage=KillChainStage.C2,
            description="Establish C2 beacon channel + data staging for exfil",
            mitre_technique="Application Layer Protocol",
            mitre_id="T1071",
            packets=packets,
        )

    def _stage_actions_on_objectives(self, src: str, dst: str) -> AttackStage:
        """ACTIONS: Lateral movement, data exfiltration, ransomware."""
        packets = []
        # Lateral movement to file server
        packets.append({
            "src_ip": dst, "dst_ip": "10.0.2.10",
            "src_port": 49185, "dst_port": 445,
            "protocol": "TCP", "length": 1400,
            "threat_score": 0.80,
        })
        # Data exfiltration (large upload)
        for i in range(5):
            packets.append({
                "src_ip": dst, "dst_ip": "91.215.85.142",
                "src_port": 49190 + i, "dst_port": 443,
                "protocol": "TCP", "length": 1400,
                "threat_score": 0.95,
            })
        # Ransomware encryption (rapid file I/O)
        for i in range(8):
            packets.append({
                "src_ip": dst, "dst_ip": "10.0.2.10",
                "src_port": 49200 + i, "dst_port": 445,
                "protocol": "TCP", "length": 1200,
                "threat_score": 0.98,
            })
        return AttackStage(
            stage=KillChainStage.ACTIONS_ON_OBJECTIVES,
            description="Lateral movement + data exfiltration + ransomware encryption",
            mitre_technique="Exfiltration Over C2 Channel",
            mitre_id="T1041",
            packets=packets,
        )

    #  Query & Stats 

    def get_campaigns(self, limit: int = 10) -> list[dict]:
        """Get recent campaigns."""
        return [c.to_dict() for c in self._campaigns[-limit:]]

    def get_stats(self) -> dict:
        """Get simulator statistics."""
        with self._lock:
            stats = dict(self._stats)
        # Compute average detection rates per stage
        if stats["avg_detection_by_stage"]:
            stats["avg_detection_by_stage"] = {
                k: round(sum(v) / len(v), 3) for k, v in stats["avg_detection_by_stage"].items()
            }
        return stats
