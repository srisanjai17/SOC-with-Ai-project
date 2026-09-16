"""Log Normalizer — converts parsed log entries into Alert objects.

Applies classification rules to map raw log fields to our Alert schema:
  - Severity classification from raw fields
  - Category inference from signatures, rules, and patterns
  - MITRE ATT&CK mapping
  - Confidence scoring
  - Asset criticality assignment
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Optional

from src.models import Alert, AlertMetadata
from .parser import Fields
import logging
logger = logging.getLogger(__name__)


#  Classification rules 

SEVERITY_KEYWORDS = {
    "critical": ["critical", "emergency", "alert", "ransomware", "rootkit",
                 "zero-day", "data breach", "domain admin compromise"],
    "high": ["high", "exploit", "malware", "trojan", "c2", "command and control",
             "exfiltration", "lateral movement", "privilege escalation",
             "brute force", "credential dump", "infiltration"],
    "medium": ["medium", "moderate", "suspicious", "unauthorized",
               "phishing", "scan", "anomaly", "policy violation"],
    "low": ["low", "informational", "minor", "routine", "port scan",
            "dns query", "certificate"],
    "info": ["info", "informational", "debug", "audit", "success",
             "logon", "logoff", "benign", "normal"],
}

CATEGORY_PATTERNS = {
    "malware": [r"malware", r"trojan", r"virus", r"ransomware", r"worm",
                r"backdoor", r"rootkit", r"keylogger"],
    "phishing": [r"phish", r"credential harvest", r"fake.*login"],
    "lateral_movement": [r"lateral", r"psexec", r"wmic", r"rdp.*internal",
                         r"pass-the-hash", r"pass-the-ticket"],
    "data_exfiltration": [r"exfil", r"data.*transfer", r"upload.*external",
                          r"dns.*tunnel", r"large.*outbound"],
    "credential_access": [r"credential", r"password", r"hash", r"mimikatz",
                          r"lsass", r"kerberoast", r"golden ticket"],
    "privilege_escalation": [r"privilege", r"escalat", r"sudo", r"root",
                             r"admin.*access"],
    "initial_access": [r"brute force", r"ssh.*fail", r"rdp.*fail",
                       r"exploit.*public", r"web.*shells"],
    "command_and_control": [r"c2", r"command.*control", r"beacon", r"callback",
                            r"keep-alive", r"reverse.*shell"],
    "defense_evasion": [r"clear.*log", r"evasion", r"obfuscat",
                        r"timestomp", r"process.*hollow"],
    "discovery": [r"scan", r"enumerat", r"recon", r"nmap", r"port.*scan",
                  r"host.*discover"],
    "collection": [r"collect", r"stage", r"gather", r"clipboard",
                   r"screen.*capture"],
    "persistence": [r"persist", r"scheduled.*task", r"registry.*run",
                    r"startup.*folder", r"service.*install"],
    "denial_of_service": [r"dos", r"ddos", r"flood", r"syn.*flood",
                          r"amplification"],
    "execution": [r"powershell", r"cmd.*exec", r"script.*exec",
                  r"macro", r"wscript", r"cscript"],
}

MITRE_CATEGORIES = {
    "malware": "T1059",
    "phishing": "T1566",
    "lateral_movement": "T1021",
    "data_exfiltration": "T1048",
    "credential_access": "T1003",
    "privilege_escalation": "T1548",
    "initial_access": "T1190",
    "command_and_control": "T1071",
    "defense_evasion": "T1562",
    "discovery": "T1046",
    "collection": "T1005",
    "persistence": "T1547",
    "denial_of_service": "T1498",
    "execution": "T1204",
}


class LogNormalizer:
    """Convert parsed log entries into Alert objects with classification."""

    def normalize(self, entries: list[dict]) -> list[Alert]:
        """Convert a batch of parsed log entries into Alert objects."""
        alerts = []
        for entry in entries:
            try:
                alert = self._normalize_entry(entry)
                if alert:
                    alerts.append(alert)
            except Exception as exc:
                logger.error(f"Error in normalizer: {exc}")
                continue
        return alerts

    def normalize_entry(self, entry: dict) -> Optional[Alert]:
        """Convert a single parsed log entry into an Alert."""
        return self._normalize_entry(entry)

    def _normalize_entry(self, entry: dict) -> Optional[Alert]:
        # Extract timestamp
        ts = self._parse_timestamp(entry.get(Fields.TIMESTAMP))

        # Extract title and description
        title = entry.get(Fields.TITLE, "Log event")
        description = entry.get(Fields.DESCRIPTION, "")

        # Skip truly empty entries
        if not title and not description:
            return None

        # Classify severity
        severity = self._classify_severity(entry)

        # Classify category
        category = self._classify_category(entry)

        # Get MITRE mapping
        mitre = entry.get(Fields.RULE_ID, "") if "MITRE" in str(entry.get(Fields.RULE_ID, "")) else None
        if not mitre:
            mitre = MITRE_CATEGORIES.get(category)

        # Build metadata
        metadata = AlertMetadata(
            source_ip=entry.get(Fields.SOURCE_IP),
            destination_ip=entry.get(Fields.DEST_IP),
            source_port=self._safe_int(entry.get(Fields.SOURCE_PORT)),
            destination_port=self._safe_int(entry.get(Fields.DEST_PORT)),
            process_name=entry.get(Fields.PROCESS_NAME),
            user=entry.get(Fields.USER),
            hostname=entry.get(Fields.HOSTNAME),
            domain=entry.get(Fields.DOMAIN),
            file_hash=entry.get(Fields.FILE_HASH),
            url=entry.get(Fields.URL),
            rule_id=entry.get(Fields.RULE_ID),
            rule_name=entry.get(Fields.RULE_NAME),
            mitre_technique=mitre,
        )

        # Compute confidence
        confidence = self._compute_confidence(entry, severity, category)

        # Compute asset criticality
        asset_crit = self._compute_asset_criticality(entry)

        # Determine source system
        source_map = {
            "suricata": "ids",
            "zeek": "ndr",
            "windows_event": "siem",
            "splunk_cim": "siem",
            "syslog": "siem",
            "csv": "siem",
        }
        source = source_map.get(entry.get(Fields.LOG_SOURCE, ""), "siem")

        return Alert(
            title=str(title)[:200],
            description=str(description)[:1000],
            source=source,
            severity=severity,
            category=category,
            timestamp=ts or datetime.now(timezone.utc),
            metadata=metadata,
            confidence=confidence,
            asset_criticality=asset_crit,
        )

    def _classify_severity(self, entry: dict) -> str:
        """Classify severity from multiple signals."""
        # 1. Explicit severity field
        raw_sev = str(entry.get(Fields.SEVERITY, "")).lower()
        for level in ["critical", "high", "medium", "low", "info"]:
            if level in raw_sev:
                return level

        # 2. Keyword matching on title + description
        text = f"{entry.get(Fields.TITLE, '')} {entry.get(Fields.DESCRIPTION, '')}".lower()
        for level, keywords in SEVERITY_KEYWORDS.items():
            if any(kw in text for kw in keywords):
                return level

        # 3. Rule-based: specific patterns
        rule_id = str(entry.get(Fields.RULE_ID, "")).lower()
        if "1" in rule_id and "suricata" in str(entry.get(Fields.LOG_SOURCE, "")):
            return "critical"  # Suricata severity 1

        return "medium"  # default

    def _classify_category(self, entry: dict) -> str:
        """Infer MITRE category from log content."""
        text = f"{entry.get(Fields.TITLE, '')} {entry.get(Fields.DESCRIPTION, '')} " \
               f"{entry.get(Fields.RULE_NAME, '')} {entry.get(Fields.RULE_ID, '')}".lower()

        for category, patterns in CATEGORY_PATTERNS.items():
            for pattern in patterns:
                if re.search(pattern, text, re.IGNORECASE):
                    return category

        return "unknown"

    def _compute_confidence(
        self, entry: dict, severity: str, category: str
    ) -> float:
        """Estimate detection confidence from available signals."""
        base = 0.5

        # Explicit rule ID = higher confidence
        if entry.get(Fields.RULE_ID):
            base += 0.15

        # Known category = higher confidence
        if category != "unknown":
            base += 0.1

        # High severity = often from trusted sources
        if severity in ("critical", "high"):
            base += 0.1

        # Multiple fields populated = more context = higher confidence
        filled_fields = sum(1 for f in [
            Fields.SOURCE_IP, Fields.DEST_IP, Fields.USER,
            Fields.HOSTNAME, Fields.PROCESS_NAME
        ] if entry.get(f))
        base += min(filled_fields * 0.03, 0.15)

        return min(round(base, 2), 0.95)

    def _compute_asset_criticality(self, entry: dict) -> float:
        """Estimate asset criticality from hostname and context."""
        hostname = str(entry.get(Fields.HOSTNAME, "")).lower()

        # Critical systems
        if any(k in hostname for k in ["dc", "domain", "ad", "auth"]):
            return 0.95
        if any(k in hostname for k in ["db", "database", "prod", "production"]):
            return 0.85
        if any(k in hostname for k in ["web", "app", "api", "server"]):
            return 0.7
        if any(k in hostname for k in ["jump", "bastion", "vpn", "gateway"]):
            return 0.8

        # Workstations
        if any(k in hostname for k in ["ws", "workstation", "pc", "desktop", "laptop"]):
            return 0.4

        return 0.5

    def _parse_timestamp(self, ts) -> Optional[datetime]:
        """Parse various timestamp formats."""
        if not ts:
            return None
        if isinstance(ts, datetime):
            return ts

        ts_str = str(ts).strip()

        # ISO format
        try:
            return datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
        except (ValueError, TypeError) as exc:
            logger.warning("Validation/parse error: %s" % exc)

        # Common formats
        for fmt in [
            "%Y-%m-%dT%H:%M:%S.%f%z",
            "%Y-%m-%dT%H:%M:%S%z",
            "%Y-%m-%d %H:%M:%S",
            "%m/%d/%Y %H:%M:%S",
            "%d/%m/%Y %H:%M:%S",
            "%b %d %H:%M:%S",
        ]:
            try:
                dt = datetime.strptime(ts_str, fmt)
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                return dt
            except ValueError as exc:
                logger.warning("Validation/parse error: %s" % exc)
                continue

        return None

    def _safe_int(self, val) -> Optional[int]:
        try:
            return int(val) if val else None
        except (ValueError, TypeError) as exc:
            logger.warning("Validation/parse error: %s" % exc)
            return None
