"""Multi-Source SOC Log Collector — ingests from diverse data feeds.

Supported sources:
  - Network: Zeek, Suricata, NetFlow, PCAP metadata
  - Endpoint: Windows Event Logs, Sysmon, CrowdStrike, Carbon Black
  - Cloud: AWS CloudTrail, Azure Activity Log, GCP Audit Log
  - Identity: Active Directory, Okta, Duo, SAML
  - Email: PhishTank, Proofpoint, Mimecast
  - Threat Intel: AlienVault OTX, VirusTotal, AbuseIPDB, MISP

Each collector normalizes raw logs into a common schema before passing
to the triage pipeline.
"""

from __future__ import annotations

import json
import random
import time
from datetime import datetime, timezone, timedelta
from typing import Any, Callable, Optional

from src.models import Alert, AlertMetadata
import logging
logger = logging.getLogger(__name__)


class LogSource:
    """Represents a configured log ingestion source."""

    def __init__(
        self,
        name: str,
        source_type: str,
        enabled: bool = True,
        poll_interval_seconds: int = 60,
        config: Optional[dict] = None,
    ):
        self.name = name
        self.source_type = source_type
        self.enabled = enabled
        self.poll_interval = poll_interval_seconds
        self.config = config or {}
        self._last_poll: Optional[datetime] = None
        self._total_ingested: int = 0
        self._errors: int = 0

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "type": self.source_type,
            "enabled": self.enabled,
            "poll_interval": self.poll_interval,
            "last_poll": self._last_poll.isoformat() if self._last_poll else None,
            "total_ingested": self._total_ingested,
            "errors": self._errors,
        }


class MultiSourceCollector:
    """Orchestrates log collection from multiple SOC data feeds."""

    def __init__(self):
        self._sources: dict[str, LogSource] = {}
        self._collectors: dict[str, Callable] = {}
        self._buffer: list[Alert] = []
        self._enrichment_queue: list[dict] = []

        # Register default sources
        self._register_defaults()

    def register_source(self, source: LogSource, collector_fn: Optional[Callable] = None):
        """Register a new log source with optional custom collector."""
        self._sources[source.name] = source
        if collector_fn:
            self._collectors[source.name] = collector_fn

    def collect(self, source_name: Optional[str] = None) -> list[Alert]:
        """Collect logs from one or all sources."""
        if source_name:
            return self._collect_from(source_name)

        all_alerts = []
        for name in self._sources:
            if self._sources[name].enabled:
                alerts = self._collect_from(name)
                all_alerts.extend(alerts)

        self._buffer.extend(all_alerts)
        return all_alerts

    def get_buffer(self, clear: bool = False) -> list[Alert]:
        """Get buffered alerts (ready for triage)."""
        result = list(self._buffer)
        if clear:
            self._buffer.clear()
        return result

    def get_sources(self) -> list[dict]:
        """List all configured sources."""
        return [s.to_dict() for s in self._sources.values()]

    def get_stats(self) -> dict:
        return {
            "total_sources": len(self._sources),
            "active_sources": sum(1 for s in self._sources.values() if s.enabled),
            "buffered_alerts": len(self._buffer),
            "total_ingested": sum(s._total_ingested for s in self._sources.values()),
            "total_errors": sum(s._errors for s in self._sources.values()),
        }

    def _collect_from(self, name: str) -> list[Alert]:
        """Collect from a specific source."""
        source = self._sources.get(name)
        if not source or not source.enabled:
            return []

        try:
            collector = self._collectors.get(name)
            if collector:
                alerts = collector()
            else:
                alerts = self._default_collect(source)

            source._last_poll = datetime.now(timezone.utc)
            source._total_ingested += len(alerts)
            return alerts
        except Exception as e:
            logger.error("Unexpected error: %s" % e)
            source._errors += 1
            return []

    def _default_collect(self, source: LogSource) -> list[Alert]:
        """Default collection behavior — generate sample data for demo."""
        # In production, this would poll the actual API/feed
        return []

    def _register_defaults(self):
        """Register default SOC data sources."""
        self._sources = {
            "zeek_network": LogSource(
                name="zeek_network",
                source_type="network",
                config={"description": "Zeek network traffic analysis", "log_types": ["conn", "http", "dns", "ssl", "files"]},
            ),
            "suricata_ids": LogSource(
                name="suricata_ids",
                source_type="network",
                config={"description": "Suricata intrusion detection", "event_types": ["alert", "dns", "http", "tls"]},
            ),
            "windows_event": LogSource(
                name="windows_event",
                source_type="endpoint",
                config={"description": "Windows Security Event Logs", "event_ids": [4624, 4625, 4688, 4720, 4726, 7045, 1102]},
            ),
            "sysmon": LogSource(
                name="sysmon",
                source_type="endpoint",
                config={"description": "Sysmon endpoint telemetry", "event_types": ["process_create", "network_connect", "file_create"]},
            ),
            "aws_cloudtrail": LogSource(
                name="aws_cloudtrail",
                source_type="cloud",
                config={"description": "AWS CloudTrail audit logs", "services": ["iam", "s3", "ec2", "lambda"]},
            ),
            "azure_activity": LogSource(
                name="azure_activity",
                source_type="cloud",
                config={"description": "Azure Activity Log", "categories": ["Administrative", "Security", "ServiceHealth"]},
            ),
            "active_directory": LogSource(
                name="active_directory",
                source_type="identity",
                config={"description": "Active Directory authentication logs"},
            ),
            "okta_sso": LogSource(
                name="okta_sso",
                source_type="identity",
                config={"description": "Okta SSO authentication events"},
            ),
            "phishing_intel": LogSource(
                name="phishing_intel",
                source_type="email",
                config={"description": "Phishing detection feeds", "feeds": ["phishtank", "proofpoint"]},
            ),
            "threat_intel": LogSource(
                name="threat_intel",
                source_type="threat_intel",
                config={"description": "Threat intelligence feeds", "feeds": ["otx", "virustotal", "abuseipdb", "misp"]},
            ),
        }


class NetworkFeedCollector:
    """Generate realistic network telemetry data for demo/testing."""

    def __init__(self, seed: int = 42):
        self.rng = random.Random(seed)
        self._internal_ranges = [f"10.0.{self.rng.randint(1,50)}.{self.rng.randint(1,254)}" for _ in range(50)]
        self._external_malicious = ["203.0.113.45", "185.220.101.1", "198.51.100.23", "45.33.32.156"]
        self._external_benign = ["8.8.8.8", "1.1.1.1", "142.250.80.46", "13.107.42.14"]

    def generate_zeek_conn(self, n: int = 100) -> list[dict]:
        """Generate Zeek conn.log entries."""
        entries = []
        for _ in range(n):
            src = self.rng.choice(self._internal_ranges)
            dst = self.rng.choice(self._internal_ranges + self._external_benign)
            entries.append({
                "ts": datetime.now(timezone.utc).isoformat(),
                "id.orig_h": src,
                "id.orig_p": self.rng.randint(49152, 65535),
                "id.resp_h": dst,
                "id.resp_p": self.rng.choice([80, 443, 53, 22, 3389, 8080]),
                "proto": "tcp",
                "service": self.rng.choice(["http", "ssl", "dns", "ssh", "-"]),
                "duration": round(self.rng.uniform(0.001, 300), 3),
                "orig_bytes": self.rng.randint(0, 1000000),
                "resp_bytes": self.rng.randint(0, 5000000),
                "conn_state": self.rng.choice(["S1", "SF", "REJ", "S0", "S3"]),
            })
        return entries

    def generate_suricata_alert(self, n: int = 50) -> list[dict]:
        """Generate Suricata EVE alert entries."""
        signatures = [
            {"sid": 2024101, "sig": "ET TROJAN Emotet C2", "cat": "command_and_control", "sev": 1},
            {"sid": 2024102, "sig": "ET MALWARE Trickbot Activity", "cat": "malware", "sev": 1},
            {"sid": 2024103, "sig": "ET SCAN Nmap SYN Scan", "cat": "discovery", "sev": 3},
            {"sid": 2024104, "sig": "GPL ATTACK_RESPONSE command completed", "cat": "execution", "sev": 2},
            {"sid": 2024105, "sig": "ET POLICY Outbound Connection to Port 4444", "cat": "command_and_control", "sev": 2},
            {"sid": 2024106, "sig": "ET EXPLOIT EternalBlue MS17-010", "cat": "initial_access", "sev": 1},
            {"sid": 2024107, "sig": "ET POLICY Possible HTTPS to Non-Standard Port", "cat": "command_and_control", "sev": 3},
            {"sid": 2024108, "sig": "ET TROJAN Cobalt Strike Beacon", "cat": "command_and_control", "sev": 1},
        ]
        entries = []
        for _ in range(n):
            sig = self.rng.choice(signatures)
            src = self.rng.choice(self._internal_ranges + self._external_malicious)
            dst = self.rng.choice(self._internal_ranges)
            entries.append({
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "event_type": "alert",
                "src_ip": src,
                "dest_ip": dst,
                "src_port": self.rng.randint(1024, 65535),
                "dest_port": self.rng.choice([80, 443, 445, 3389, 4444, 8443]),
                "proto": "TCP",
                "alert": {
                    "action": self.rng.choice(["allowed", "blocked"]),
                    "severity": sig["sev"],
                    "signature": sig["sig"],
                    "signature_id": sig["sid"],
                    "category": sig["cat"],
                },
            })
        return entries


class EndpointFeedCollector:
    """Generate realistic endpoint telemetry data for demo/testing."""

    def __init__(self, seed: int = 42):
        self.rng = random.Random(seed)
        self._hosts = [f"WS-{i:02d}" for i in range(1, 21)] + ["DC-01", "DC-02", "SRV-WEB-01", "SRV-APP-01"]
        self._users = [f"user_{i:03d}" for i in range(1, 21)] + ["admin", "svc-backup", "SYSTEM"]

    def generate_windows_events(self, n: int = 100) -> list[dict]:
        """Generate Windows Security Event Log entries."""
        event_ids = [
            (4624, "Logon Success", "info"),
            (4625, "Logon Failure", "low"),
            (4688, "Process Created", "info"),
            (4697, "Service Installed", "medium"),
            (4720, "User Account Created", "medium"),
            (4726, "User Account Deleted", "high"),
            (4732, "Member Added to Local Group", "high"),
            (4768, "Kerberos TGT Request", "info"),
            (4769, "Kerberos Service Ticket", "info"),
            (4771, "Kerberos Pre-Auth Failed", "medium"),
            (7045, "Service Install", "medium"),
            (1102, "Audit Log Cleared", "critical"),
        ]
        entries = []
        for _ in range(n):
            eid, desc, sev = self.rng.choice(event_ids)
            entries.append({
                "EventID": eid,
                "Level": {"info": 4, "low": 3, "medium": 2, "high": 1, "critical": 0}[sev],
                "TimeCreated": datetime.now(timezone.utc).isoformat(),
                "ComputerName": self.rng.choice(self._hosts),
                "Channel": "Security",
                "Message": desc,
                "EventData": {
                    "TargetUserName": self.rng.choice(self._users),
                    "IpAddress": self.rng.choice(["-", "10.0." + str(self.rng.randint(1,50)) + "." + str(self.rng.randint(1,254))]),
                    "NewProcessName": self.rng.choice(["C:\\Windows\\System32\\cmd.exe", "C:\\Windows\\System32\\powershell.exe", "C:\\Windows\\System32\\svchost.exe"]),
                },
            })
        return entries

    def generate_sysmon(self, n: int = 50) -> list[dict]:
        """Generate Sysmon event entries."""
        event_types = [
            (1, "Process Create", ["C:\\Windows\\System32\\cmd.exe", "C:\\Windows\\System32\\powershell.exe", "C:\\Program Files\\Sysinternals\\PsExec.exe"]),
            (3, "Network Connect", ["chrome.exe", "svchost.exe", "powershell.exe"]),
            (7, "Image Loaded", ["ntdll.dll", "kernel32.dll", "amsi.dll"]),
            (11, "File Created", ["C:\\Temp\\script.ps1", "C:\\Users\\Public\\payload.exe"]),
        ]
        entries = []
        for _ in range(n):
            eid, desc, images = self.rng.choice(event_types)
            entries.append({
                "EventID": eid,
                "TimeCreated": datetime.now(timezone.utc).isoformat(),
                "Computer": self.rng.choice(["WS-01", "WS-05", "DC-01"]),
                "User": self.rng.choice(["user_001", "admin", "SYSTEM"]),
                "Description": desc,
                "Image": self.rng.choice(images),
                "CommandLine": f"sample command for {desc}",
                "ParentImage": "C:\\Windows\\explorer.exe",
            })
        return entries


class CloudFeedCollector:
    """Generate realistic cloud audit log data for demo/testing."""

    def __init__(self, seed: int = 42):
        self.rng = random.Random(seed)

    def generate_aws_cloudtrail(self, n: int = 50) -> list[dict]:
        """Generate AWS CloudTrail event entries."""
        events = [
            ("ConsoleLogin", "iam", "signin"),
            ("CreateAccessKey", "iam", "security"),
            ("AttachUserPolicy", "iam", "security"),
            ("CreateRole", "iam", "security"),
            ("RunInstances", "ec2", "management"),
            ("PutObject", "s3", "data"),
            ("DeleteBucket", "s3", "management"),
            ("AuthorizeSecurityGroupIngress", "ec2", "network"),
            ("CreateLambdaFunction", "lambda", "management"),
            ("AssumeRole", "sts", "security"),
        ]
        entries = []
        for _ in range(n):
            event_name, service, category = self.rng.choice(events)
            entries.append({
                "eventVersion": "1.05",
                "eventTime": datetime.now(timezone.utc).isoformat(),
                "eventName": event_name,
                "eventSource": f"{service}.amazonaws.com",
                "awsRegion": "us-east-1",
                "sourceIPAddress": f"203.0.113.{self.rng.randint(1,254)}",
                "userIdentity": {
                    "type": "IAMUser",
                    "principalId": f"AROA{self.rng.randint(100000000,999999999)}",
                    "arn": f"arn:aws:iam::123456789:user/user_{self.rng.randint(1,20):03d}",
                    "userName": f"user_{self.rng.randint(1,20):03d}",
                },
                "eventCategory": category,
                "recipientAccountId": "123456789",
            })
        return entries

    def generate_azure_activity(self, n: int = 50) -> list[dict]:
        """Generate Azure Activity Log entries."""
        operations = [
            ("Microsoft.Compute/virtualMachines/start/action", "Administrative"),
            ("Microsoft.Network/securityGroups/write", "Administrative"),
            ("Microsoft.Authorization/roleAssignments/write", "Security"),
            ("Microsoft.Storage/storageAccounts/blobServices/containers/write", "Administrative"),
            ("Microsoft.KeyVault/vaults/secrets/write", "Security"),
        ]
        entries = []
        for _ in range(n):
            op, cat = self.rng.choice(operations)
            entries.append({
                "time": datetime.now(timezone.utc).isoformat(),
                "operationName": op,
                "category": cat,
                "resourceProvider": "Microsoft Azure",
                "resourceGroup": f"rg-prod-{self.rng.randint(1,5)}",
                "caller": f"user_{self.rng.randint(1,20):03d}@corp.com",
                "resultType": "Success",
                "status": {"code": "Succeeded"},
                "properties": {"statusMessage": "Operation completed"},
            })
        return entries
