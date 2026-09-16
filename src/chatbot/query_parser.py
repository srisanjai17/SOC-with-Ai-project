"""NL Query Parser — converts natural language SOC questions into structured queries.

Supports queries about:
- Severity levels (critical, high, medium, low, info)
- Time ranges (last hour, last 24 hours, today, last week)
- Categories (malware, phishing, brute force, etc.)
- IP addresses
- User names
- Hostnames
- MITRE techniques
- Actions (escalate, investigate, monitor, suppressed)
- Counts and summaries
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Optional
from datetime import datetime, timedelta, timezone


@dataclass
class ParsedQuery:
    """Structured representation of a parsed NL query."""
    intent: str = "search"  # search, count, summary, top, stats, help, explain
    severity: Optional[str] = None
    severity_min: Optional[str] = None
    time_range_hours: Optional[int] = None
    category: Optional[str] = None
    source_ip: Optional[str] = None
    user: Optional[str] = None
    hostname: Optional[str] = None
    mitre_technique: Optional[str] = None
    action: Optional[str] = None
    limit: int = 10
    sort_by: str = "score"  # score, severity, time
    sort_desc: bool = True
    keywords: list[str] = field(default_factory=list)
    raw_text: str = ""


SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

CATEGORY_KEYWORDS = {
    "malware": ["malware", "virus", "trojan", "ransomware", "encrypt"],
    "phishing": ["phishing", "phish", "spearphish", "credential harvest"],
    "brute_force": ["brute", "brute force", "password spray", "credential stuffing"],
    "data_exfiltration": ["exfiltrat", "data leak", "data transfer", "data theft"],
    "lateral_movement": ["lateral", "psexec", "wmic", "move between"],
    "credential_access": ["credential", "mimikatz", "hash dump", "lsass"],
    "command_and_control": ["c2", "command and control", "beacon", "callback"],
    "initial_access": ["initial access", "exploit", "vpn"],
    "persistence": ["persist", "scheduled task", "registry", "startup"],
    "execution": ["execution", "powershell", "cmd.exe", "script"],
    "defense_evasion": ["evasion", "hide", "obfusc", "defense"],
    "discovery": ["scan", "recon", "enumerat", "discover"],
}

MITRE_TECHNIQUES = {
    "T1486": "Data Encrypted for Impact (Ransomware)",
    "T1003": "OS Credential Dumping",
    "T1021": "Remote Services (Lateral Movement)",
    "T1048": "Exfiltration Over Alternative Protocol",
    "T1071": "Application Layer Protocol (C2)",
    "T1110": "Brute Force",
    "T1566": "Phishing",
    "T1059": "Command and Scripting Interpreter",
    "T1046": "Network Service Discovery",
    "T1547": "Boot or Logon Autostart Execution",
    "T1190": "Exploit Public-Facing Application",
    "T1562": "Impair Defenses",
    "T1078": "Valid Accounts",
    "T1053": "Scheduled Task/Job",
}


class NLQueryParser:
    """Parse natural language analyst queries into structured query objects."""

    def parse(self, text: str) -> ParsedQuery:
        """Parse a natural language query string."""
        q = ParsedQuery(raw_text=text)
        lower = text.lower().strip()

        #  Intent detection 
        q.intent = self._detect_intent(lower)

        #  Severity 
        q.severity, q.severity_min = self._parse_severity(lower)

        #  Time range 
        q.time_range_hours = self._parse_time_range(lower)

        #  Category 
        q.category = self._parse_category(lower)

        #  IP address 
        q.source_ip = self._parse_ip(text)

        #  User 
        q.user = self._parse_user(lower, text)

        #  Hostname 
        q.hostname = self._parse_hostname(lower, text)

        #  MITRE technique 
        q.mitre_technique = self._parse_mitre(lower)

        #  Action 
        q.action = self._parse_action(lower)

        #  Limit 
        limit_match = re.search(r'(?:top|show|give me|list)\s+(\d+)', lower)
        if limit_match:
            q.limit = min(int(limit_match.group(1)), 100)

        return q

    def _detect_intent(self, text: str) -> str:
        if re.search(r'\b(how many|count|total|number of)\b', text):
            return "count"
        if re.search(r'\b(help|what can|how do|how to|example)\b', text):
            return "help"
        if re.search(r'\b(explain|why|reason|cause)\b', text):
            return "explain"
        if re.search(r'\b(summary|overview|status|dashboard)\b', text):
            return "summary"
        if re.search(r'\b(top|highest|most|worst|biggest|priority|critical)\b', text):
            return "top"
        if re.search(r'\b(stats|statistics|metrics|performance)\b', text):
            return "stats"
        return "search"

    def _parse_severity(self, text: str) -> tuple[Optional[str], Optional[str]]:
        severity = None
        severity_min = None

        for sev in ["critical", "high", "medium", "low", "info"]:
            if re.search(rf'\b{sev}\b', text):
                if severity is None:
                    severity = sev

        # "above medium" / "at least high" / ">= critical"
        range_match = re.search(r'(?:above|at least|>=?|more severe than)\s+(critical|high|medium|low)', text)
        if range_match:
            severity_min = range_match.group(1)
            severity = None

        # "between low and high"
        between = re.search(r'between\s+(low|medium|high)\s+and\s+(medium|high|critical)', text)
        if between:
            severity = None
            severity_min = between.group(1)

        return severity, severity_min

    def _parse_time_range(self, text: str) -> Optional[int]:
        m = re.search(r'(?:last|past|within)\s+(\d+)\s+(hour|hr|h|minute|min|m|day|d|week|w|month)', text)
        if m:
            num = int(m.group(1))
            unit = m.group(2)
            if unit.startswith('h'):
                return num
            elif unit.startswith('m') and unit.startswith('min'):
                return max(1, num // 60)
            elif unit.startswith('d'):
                return num * 24
            elif unit.startswith('w'):
                return num * 24 * 7
            elif unit.startswith('month'):
                return num * 24 * 30

        if re.search(r'\btoday\b', text):
            now = datetime.now(timezone.utc)
            return now.hour + 1
        if re.search(r'\bthis hour\b', text):
            return 1
        if re.search(r'\blast hour\b', text):
            return 1
        if re.search(r'\blast 24\s*h', text) or re.search(r'\b24\s*h', text) or re.search(r'\bpast day\b', text):
            return 24
        if re.search(r'\blast week\b', text):
            return 168
        if re.search(r'\blast month\b', text):
            return 720

        return None

    def _parse_category(self, text: str) -> Optional[str]:
        for cat, keywords in CATEGORY_KEYWORDS.items():
            for kw in keywords:
                if kw in text:
                    return cat
        return None

    def _parse_ip(self, text: str) -> Optional[str]:
        m = re.search(r'\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b', text)
        return m.group(1) if m else None

    def _parse_user(self, lower: str, text: str) -> Optional[str]:
        m = re.search(r'(?:user|account)\s+[\'"]?([a-zA-Z0-9._@-]+)[\'"]?', lower)
        if m:
            return m.group(1)
        # Also match "for <user>" pattern
        m = re.search(r'\bfor\s+([a-zA-Z0-9._@-]+)\b', lower)
        if m and len(m.group(1)) > 2:
            return m.group(1)
        return None

    def _parse_hostname(self, lower: str, text: str) -> Optional[str]:
        m = re.search(r'(?:host(?:name)?|server|machine|workstation|on)\s+[\'"]?([a-zA-Z0-9._-]+)[\'"]?', lower)
        if m:
            return m.group(1)
        return None

    def _parse_mitre(self, text: str) -> Optional[str]:
        m = re.search(r'(T\d{4}(?:\.\d{3})?)', text, re.IGNORECASE)
        if m:
            return m.group(1).upper()
        for tech_id, desc in MITRE_TECHNIQUES.items():
            desc_lower = desc.lower()
            for word in desc_lower.split():
                if len(word) > 4 and word in text:
                    return tech_id
        return None

    def _parse_action(self, text: str) -> Optional[str]:
        # Match root words and common inflections
        action_patterns = {
            "escalate": r'\b(escalat|escalat\w*)\b',
            "investigate": r'\b(investigat|investigat\w*|needs?.*review)\b',
            "monitor": r'\b(monitor|watching|surveillance)\b',
            "suppress": r'\b(suppress|suppressed|noise|false positive|ignored|block)\b',
        }
        for action, pattern in action_patterns.items():
            if re.search(pattern, text):
                return action
        return None
