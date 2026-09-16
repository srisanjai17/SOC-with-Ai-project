"""Open SOC Dataset Adapters — loads and normalizes public datasets.

Supported datasets:
  - CICIDS-2017: Canadian Institute for Cybersecurity IDS dataset
    Contains normal and attack traffic (brute force, XSS, infiltration, botnet, etc.)
    Source: https://www.unb.ca/cic/datasets/ids-2017.html

  - CERT Insider Threat: Carnegie Mellon CERT insider threat dataset
    Contains user activity logs with insider threat scenarios
    Source: https://kilthub.cmu.edu/articles/dataset/Insider_Threat_Test_Dataset/12841247

  - NSL-KDD: Improved version of KDD Cup 1999 dataset
    Contains network intrusion detection samples
    Source: https://www.unb.ca/cic/datasets/nsl.html

These adapters generate synthetic data that mirrors the structure of these
real datasets, allowing the system to be demonstrated without downloading
multi-GB files. In production, point them at actual data files.
"""

from __future__ import annotations

import csv
import io
import json
import random
from datetime import datetime, timezone, timedelta
from typing import Optional

from src.models import Alert, AlertMetadata


class CICIDSDataset:
    """CICIDS-2017 dataset adapter.

    Generates synthetic data matching the CICIDS CSV schema:
    Flow ID, Source IP, Destination IP, Source Port, Destination Port,
    Protocol, Timestamp, Total Fwd/Backward Packets, Flow Bytes/s,
    Label (BENIGN or attack type)
    """

    ATTACK_TYPES = [
        ("DoS Hulk", "denial_of_service", "high", "T1498"),
        ("DoS GoldenEye", "denial_of_service", "high", "T1498"),
        ("DDoS", "denial_of_service", "high", "T1498"),
        ("PortScan", "discovery", "low", "T1046"),
        ("FTP-Patator", "credential_access", "medium", "T1110"),
        ("SSH-Patator", "credential_access", "medium", "T1110"),
        ("Web Attack - Brute Force", "credential_access", "medium", "T1110"),
        ("Web Attack - XSS", "execution", "medium", "T1189"),
        ("Web Attack - SQL Injection", "initial_access", "high", "T1190"),
        ("Infiltration", "lateral_movement", "critical", "T1021"),
        ("Bot", "command_and_control", "high", "T1071"),
        ("Heartbleed", "data_exfiltration", "critical", "T1048"),
    ]

    def __init__(self, seed: int = 42):
        self.rng = random.Random(seed)

    def generate(self, n: int = 10000, attack_ratio: float = 0.15) -> list[Alert]:
        """Generate n alerts mimicking CICIDS-2017 distribution."""
        alerts = []
        n_attacks = int(n * attack_ratio)
        n_benign = n - n_attacks

        # Benign traffic
        for _ in range(n_benign):
            alerts.append(self._make_benign())

        # Attack traffic
        for _ in range(n_attacks):
            attack = self.rng.choice(self.ATTACK_TYPES)
            alerts.append(self._make_attack(attack))

        self.rng.shuffle(alerts)
        return alerts

    def generate_csv(self, n: int = 10000) -> str:
        """Generate CICIDS-format CSV string."""
        alerts = self.generate(n)
        output = io.StringIO()
        writer = csv.writer(output)

        header = [
            "Flow ID", "Source IP", "Destination IP", "Source Port",
            "Destination Port", "Protocol", "Timestamp",
            "Total Fwd Packets", "Total Bwd Packets",
            "Flow Bytes/s", "Label"
        ]
        writer.writerow(header)

        for a in alerts:
            flow_id = f"{a.metadata.source_ip}-{a.metadata.destination_ip}-" \
                      f"{a.metadata.source_port or 0}-{a.metadata.destination_port or 0}"
            writer.writerow([
                flow_id,
                a.metadata.source_ip or "",
                a.metadata.destination_ip or "",
                a.metadata.source_port or 0,
                a.metadata.destination_port or 0,
                "TCP",
                a.timestamp.isoformat() if a.timestamp else "",
                self.rng.randint(1, 100),
                self.rng.randint(0, 50),
                round(self.rng.uniform(0, 1e6), 2),
                a.title if a.severity != "info" else "BENIGN",
            ])

        return output.getvalue()

    def _make_benign(self) -> Alert:
        now = datetime.now(timezone.utc)
        ts = now - timedelta(seconds=self.rng.uniform(0, 86400))
        return Alert(
            title="Normal network flow",
            description="Benign network traffic.",
            source="ndr",
            severity="info",
            category="unknown",
            timestamp=ts,
            metadata=AlertMetadata(
                source_ip=f"10.0.{self.rng.randint(1,50)}.{self.rng.randint(1,254)}",
                destination_ip=f"10.0.{self.rng.randint(1,50)}.{self.rng.randint(1,254)}",
                source_port=self.rng.randint(49152, 65535),
                destination_port=self.rng.choice([80, 443, 53, 22, 3389]),
            ),
            confidence=0.1,
            asset_criticality=0.2,
        )

    def _make_attack(self, attack: tuple) -> Alert:
        name, category, severity, mitre = attack
        now = datetime.now(timezone.utc)
        ts = now - timedelta(seconds=self.rng.uniform(0, 86400))

        return Alert(
            title=f"CICIDS: {name}",
            description=f"Detected {name} attack pattern from CICIDS-2017 dataset.",
            source="ids",
            severity=severity,
            category=category,
            timestamp=ts,
            metadata=AlertMetadata(
                source_ip=f"203.0.113.{self.rng.randint(1,254)}",
                destination_ip=f"10.0.{self.rng.randint(1,50)}.{self.rng.randint(1,254)}",
                source_port=self.rng.randint(1024, 65535),
                destination_port=self.rng.choice([80, 443, 22, 21, 3389]),
                mitre_technique=mitre,
                rule_id=f"CICIDS-{self.rng.randint(1000,9999)}",
            ),
            confidence=round(self.rng.uniform(0.6, 0.95), 2),
            asset_criticality=round(self.rng.uniform(0.3, 0.8), 2),
        )


class CERTDataset:
    """CERT Insider Threat dataset adapter.

    Generates synthetic data matching the CERT CSV schema:
    date, user, PC, email_from, email_to, email_attachment, file_server,
    http_user_agent, activity (logon/logoff/file open/http),
    threat (Yes/No), role, department
    """

    DEPARTMENTS = ["IT", "Finance", "Engineering", "HR", "Marketing", "Legal", "Sales"]
    ROLES = ["admin", "analyst", "developer", "manager", "intern", "director"]
    USERS = [f"user_{i:03d}" for i in range(1, 51)]

    def __init__(self, seed: int = 42):
        self.rng = random.Random(seed)

    def generate(self, n: int = 10000, insider_ratio: float = 0.02) -> list[Alert]:
        """Generate n alerts mimicking CERT insider threat dataset."""
        alerts = []
        n_insider = int(n * insider_ratio)
        n_normal = n - n_insider

        for _ in range(n_normal):
            alerts.append(self._make_normal_activity())

        for _ in range(n_insider):
            alerts.append(self._make_insider_threat())

        self.rng.shuffle(alerts)
        return alerts

    def generate_csv(self, n: int = 10000) -> str:
        """Generate CERT-format CSV string."""
        alerts = self.generate(n)
        output = io.StringIO()
        writer = csv.DictWriter(output, fieldnames=[
            "date", "user", "pc", "activity", "threat", "role", "department"
        ])
        writer.writeheader()

        for a in alerts:
            writer.writerow({
                "date": a.timestamp.strftime("%m/%d/%Y") if a.timestamp else "",
                "user": a.metadata.user or "",
                "pc": a.metadata.hostname or "",
                "activity": a.category,
                "threat": "Yes" if a.severity in ("critical", "high") else "No",
                "role": self.rng.choice(self.ROLES),
                "department": self.rng.choice(self.DEPARTMENTS),
            })

        return output.getvalue()

    def _make_normal_activity(self) -> Alert:
        user = self.rng.choice(self.USERS)
        now = datetime.now(timezone.utc)
        ts = now - timedelta(seconds=self.rng.uniform(0, 86400))
        activities = ["logon", "logoff", "file_access", "email_send", "http_browse"]
        activity = self.rng.choice(activities)

        return Alert(
            title=f"CERT: {activity} by {user}",
            description=f"Normal user activity: {activity}.",
            source="siem",
            severity="info",
            category="unknown",
            timestamp=ts,
            metadata=AlertMetadata(
                user=user,
                hostname=f"PC-{self.rng.randint(1,20):02d}",
            ),
            confidence=0.1,
            asset_criticality=0.2,
        )

    def _make_insider_threat(self) -> Alert:
        user = self.rng.choice(self.USERS)
        now = datetime.now(timezone.utc)
        ts = now - timedelta(seconds=self.rng.uniform(0, 86400))
        threats = [
            ("data_exfiltration", "critical", "T1048", "Bulk file downloads to external USB"),
            ("credential_access", "high", "T1003", "Accessing credential stores"),
            ("privilege_escalation", "high", "T1548", "Attempting unauthorized privilege elevation"),
            ("defense_evasion", "high", "T1070", "Clearing event logs"),
            ("collection", "medium", "T1005", "Collecting sensitive documents"),
        ]
        category, severity, mitre, desc = self.rng.choice(threats)

        return Alert(
            title=f"CERT Insider: {desc} ({user})",
            description=f"Insider threat activity by {user}: {desc}.",
            source="siem",
            severity=severity,
            category=category,
            timestamp=ts,
            metadata=AlertMetadata(
                user=user,
                hostname=f"PC-{self.rng.randint(1,20):02d}",
                mitre_technique=mitre,
                rule_id=f"CERT-{self.rng.randint(1000,9999)}",
            ),
            confidence=round(self.rng.uniform(0.5, 0.85), 2),
            asset_criticality=round(self.rng.uniform(0.5, 0.9), 2),
        )


class NSLDDataset:
    """NSL-KDD dataset adapter.

    Generates synthetic data matching NSL-KDD CSV schema:
    duration, protocol_type, service, flag, src_bytes, dst_bytes, land,
    wrong_fragment, urgent, hot, num_failed_logins, logged_in, num_compromised,
    root_shell, su_attempted, num_root, num_file_creations, num_shells,
    num_access_files, num_outbound_cmds, is_host_login, is_guest_login,
    count, srv_count, serror_rate, srv_serror_rate, rerror_rate,
    srv_rerror_rate, same_srv_rate, diff_srv_rate, srv_diff_host_rate,
    dst_host_count, dst_host_srv_count, dst_host_same_srv_rate,
    dst_host_diff_srv_rate, dst_host_same_src_port_rate,
    dst_host_srv_diff_host_rate, dst_host_serror_rate,
    dst_host_srv_serror_rate, dst_host_rerror_rate,
    dst_host_srv_rerror_rate, label, difficulty_level
    """

    ATTACK_TYPES = [
        ("neptune", "denial_of_service", "high", "T1498"),
        ("smurf", "denial_of_service", "high", "T1498"),
        ("back", "denial_of_service", "medium", "T1498"),
        ("teardrop", "denial_of_service", "medium", "T1498"),
        ("portsweep", "discovery", "low", "T1046"),
        ("ipsweep", "discovery", "low", "T1046"),
        ("nmap", "discovery", "low", "T1046"),
        ("satan", "discovery", "medium", "T1046"),
        ("warezclient", "data_exfiltration", "medium", "T1048"),
        ("warezmaster", "data_exfiltration", "high", "T1048"),
        ("guess_passwd", "credential_access", "high", "T1110"),
        ("buffer_overflow", "privilege_escalation", "critical", "T1068"),
        ("rootkit", "defense_evasion", "critical", "T1014"),
        ("loadmodule", "execution", "critical", "T1059"),
        ("perl", "execution", "high", "T1059"),
        ("spy", "collection", "medium", "T1005"),
    ]

    PROTOCOLS = ["tcp", "udp", "icmp"]
    SERVICES = ["http", "smtp", "ftp", "telnet", "ssh", "domain", "pop_3",
                 "imap4", "finger", "auth", "ntp_u", "other", "private",
                 "eco_i", "ecr_i", "tim_i", "urp_i"]
    FLAGS = ["SF", "S0", "REJ", "RSTR", "RSTO", "SH", "S1", "S2", "S3",
             "OTH", "RSTOS0"]

    def __init__(self, seed: int = 42):
        self.rng = random.Random(seed)

    def generate(self, n: int = 10000, attack_ratio: float = 0.20) -> list[Alert]:
        """Generate n alerts mimicking NSL-KDD distribution."""
        alerts = []
        n_attacks = int(n * attack_ratio)
        n_benign = n - n_attacks

        for _ in range(n_benign):
            alerts.append(self._make_benign())

        for _ in range(n_attacks):
            attack = self.rng.choice(self.ATTACK_TYPES)
            alerts.append(self._make_attack(attack))

        self.rng.shuffle(alerts)
        return alerts

    def generate_csv(self, n: int = 10000) -> str:
        """Generate NSL-KDD-format CSV string."""
        alerts = self.generate(n)
        output = io.StringIO()
        writer = csv.writer(output)

        header = [
            "duration", "protocol_type", "service", "flag",
            "src_bytes", "dst_bytes", "land", "wrong_fragment",
            "hot", "num_failed_logins", "logged_in",
            "count", "srv_count", "serror_rate", "same_srv_rate",
            "diff_srv_rate", "dst_host_count", "dst_host_srv_count",
            "dst_host_same_srv_rate", "label", "difficulty_level"
        ]
        writer.writerow(header)

        for a in alerts:
            writer.writerow([
                self.rng.randint(0, 3600),
                self.rng.choice(self.PROTOCOLS),
                self.rng.choice(self.SERVICES),
                self.rng.choice(self.FLAGS),
                self.rng.randint(0, 65535),
                self.rng.randint(0, 65535),
                0,
                self.rng.randint(0, 3),
                self.rng.randint(0, 5),
                self.rng.randint(0, 10),
                self.rng.choice([0, 1]),
                self.rng.randint(0, 100),
                self.rng.randint(0, 50),
                round(self.rng.uniform(0, 1), 2),
                round(self.rng.uniform(0, 1), 2),
                round(self.rng.uniform(0, 1), 2),
                self.rng.randint(0, 255),
                self.rng.randint(0, 255),
                round(self.rng.uniform(0, 1), 2),
                a.title if a.severity != "info" else "normal",
                self.rng.randint(1, 21),
            ])

        return output.getvalue()

    def _make_benign(self) -> Alert:
        now = datetime.now(timezone.utc)
        ts = now - timedelta(seconds=self.rng.uniform(0, 86400))
        return Alert(
            title="Normal network connection",
            description="Benign network activity.",
            source="ids",
            severity="info",
            category="unknown",
            timestamp=ts,
            metadata=AlertMetadata(
                source_ip=f"10.0.{self.rng.randint(1,50)}.{self.rng.randint(1,254)}",
                destination_ip=f"10.0.{self.rng.randint(1,50)}.{self.rng.randint(1,254)}",
                source_port=self.rng.randint(49152, 65535),
                destination_port=self.rng.choice([80, 443, 53, 22]),
            ),
            confidence=0.1,
            asset_criticality=0.2,
        )

    def _make_attack(self, attack: tuple) -> Alert:
        name, category, severity, mitre = attack
        now = datetime.now(timezone.utc)
        ts = now - timedelta(seconds=self.rng.uniform(0, 86400))

        return Alert(
            title=f"NSL-KDD: {name} attack",
            description=f"Detected {name} attack from NSL-KDD dataset.",
            source="ids",
            severity=severity,
            category=category,
            timestamp=ts,
            metadata=AlertMetadata(
                source_ip=f"203.0.113.{self.rng.randint(1,254)}",
                destination_ip=f"10.0.{self.rng.randint(1,50)}.{self.rng.randint(1,254)}",
                source_port=self.rng.randint(1024, 65535),
                destination_port=self.rng.choice([80, 443, 22, 21, 23]),
                mitre_technique=mitre,
                rule_id=f"NSL-{self.rng.randint(1000,9999)}",
            ),
            confidence=round(self.rng.uniform(0.5, 0.9), 2),
            asset_criticality=round(self.rng.uniform(0.2, 0.7), 2),
        )
