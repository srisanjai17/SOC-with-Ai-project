"""Threat Intelligence enrichment engine.

Provides IOC lookup, IP/domain reputation scoring, MITRE ATT&CK technique mapping,
and alert enrichment with contextual threat data.
"""

from __future__ import annotations

import hashlib
import time
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Optional
import logging

logger = logging.getLogger(__name__)


#  MITRE ATT&CK Technique Database 

MITRE_TECHNIQUES = {
    "T1486": {"name": "Data Encrypted for Impact", "tactic": "impact", "severity_boost": 0.3},
    "T1489": {"name": "Service Stop", "tactic": "impact", "severity_boost": 0.2},
    "T1490": {"name": "Inhibit System Recovery", "tactic": "impact", "severity_boost": 0.25},
    "T1003": {"name": "OS Credential Dumping", "tactic": "credential-access", "severity_boost": 0.4},
    "T1003.001": {"name": "LSASS Memory", "tactic": "credential-access", "severity_boost": 0.45},
    "T1021": {"name": "Remote Services", "tactic": "lateral-movement", "severity_boost": 0.3},
    "T1021.001": {"name": "RDP", "tactic": "lateral-movement", "severity_boost": 0.25},
    "T1021.002": {"name": "SMB/Windows Admin Shares", "tactic": "lateral-movement", "severity_boost": 0.3},
    "T1047": {"name": "Windows Management Instrumentation", "tactic": "execution", "severity_boost": 0.2},
    "T1048": {"name": "Exfiltration Over Alternative Protocol", "tactic": "exfiltration", "severity_boost": 0.35},
    "T1053": {"name": "Scheduled Task/Job", "tactic": "persistence", "severity_boost": 0.2},
    "T1055": {"name": "Process Injection", "tactic": "defense-evasion", "severity_boost": 0.3},
    "T1059": {"name": "Command and Scripting Interpreter", "tactic": "execution", "severity_boost": 0.15},
    "T1059.001": {"name": "PowerShell", "tactic": "execution", "severity_boost": 0.2},
    "T1059.003": {"name": "Windows Command Shell", "tactic": "execution", "severity_boost": 0.15},
    "T1070": {"name": "Indicator Removal", "tactic": "defense-evasion", "severity_boost": 0.25},
    "T1071": {"name": "Application Layer Protocol", "tactic": "command-and-control", "severity_boost": 0.2},
    "T1078": {"name": "Valid Accounts", "tactic": "initial-access", "severity_boost": 0.3},
    "T1078.001": {"name": "Default Accounts", "tactic": "initial-access", "severity_boost": 0.35},
    "T1098": {"name": "Account Manipulation", "tactic": "persistence", "severity_boost": 0.25},
    "T1105": {"name": "Ingress Tool Transfer", "tactic": "command-and-control", "severity_boost": 0.2},
    "T1110": {"name": "Brute Force", "tactic": "credential-access", "severity_boost": 0.25},
    "T1113": {"name": "Screen Capture", "tactic": "collection", "severity_boost": 0.15},
    "T1133": {"name": "External Remote Services", "tactic": "initial-access", "severity_boost": 0.2},
    "T1190": {"name": "Exploit Public-Facing Application", "tactic": "initial-access", "severity_boost": 0.35},
    "T1199": {"name": "Trusted Relationship", "tactic": "initial-access", "severity_boost": 0.2},
    "T1204": {"name": "User Execution", "tactic": "initial-access", "severity_boost": 0.15},
    "T1210": {"name": "Exploitation of Remote Services", "tactic": "lateral-movement", "severity_boost": 0.35},
    "T1497": {"name": "Virtualization/Sandbox Evasion", "tactic": "defense-evasion", "severity_boost": 0.2},
    "T1562": {"name": "Impair Defenses", "tactic": "defense-evasion", "severity_boost": 0.3},
    "T1562.001": {"name": "Disable or Modify Tools", "tactic": "defense-evasion", "severity_boost": 0.35},
    "T1569": {"name": "System Services", "tactic": "execution", "severity_boost": 0.2},
    "T1572": {"name": "Protocol Tunneling", "tactic": "command-and-control", "severity_boost": 0.25},
}

MITRE_TACTICS = {
    "initial-access": {"color": "#e74c3c", "description": "Techniques used to gain initial foothold"},
    "execution": {"color": "#e67e22", "description": "Techniques for running malicious code"},
    "persistence": {"color": "#f39c12", "description": "Techniques to maintain access"},
    "privilege-escalation": {"color": "#e74c3c", "description": "Techniques to gain higher privileges"},
    "defense-evasion": {"color": "#9b59b6", "description": "Techniques to avoid detection"},
    "credential-access": {"color": "#e74c3c", "description": "Techniques to steal credentials"},
    "discovery": {"color": "#3498db", "description": "Techniques to understand environment"},
    "lateral-movement": {"color": "#e74c3c", "description": "Techniques to move through network"},
    "collection": {"color": "#2ecc71", "description": "Techniques to gather data"},
    "exfiltration": {"color": "#e74c3c", "description": "Techniques to steal data"},
    "command-and-control": {"color": "#e74c3c", "description": "Techniques to communicate with compromised systems"},
    "impact": {"color": "#e74c3c", "description": "Techniques to disrupt availability"},
}


#  IP Reputation Database 

KNOWN_MALICIOUS_IPS = {
    "185.220.101.1": {"reputation": "malicious", "threat_type": "tor_exit_node", "risk": 0.9, "source": "threat_intel"},
    "185.220.101.2": {"reputation": "malicious", "threat_type": "tor_exit_node", "risk": 0.9, "source": "threat_intel"},
    "203.0.113.45": {"reputation": "malicious", "threat_type": "brute_force", "risk": 0.8, "source": "threat_intel"},
    "198.51.100.23": {"reputation": "suspicious", "threat_type": "scanning", "risk": 0.5, "source": "threat_intel"},
    "10.0.0.0/8": {"reputation": "internal", "threat_type": "none", "risk": 0.05, "source": "rfc1918"},
    "172.16.0.0/12": {"reputation": "internal", "threat_type": "none", "risk": 0.05, "source": "rfc1918"},
    "192.168.0.0/16": {"reputation": "internal", "threat_type": "none", "risk": 0.05, "source": "rfc1918"},
}


@dataclass
class IOCMatch:
    """An IOC (Indicator of Compromise) match."""
    ioc_type: str  # ip, domain, hash, url
    value: str
    reputation: str
    threat_type: str
    risk_score: float
    source: str
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None
    tags: list[str] = field(default_factory=list)


@dataclass
class ThreatContext:
    """Enriched threat context for an alert."""
    source_ip_reputation: Optional[dict] = None
    mitre_techniques: list[dict] = field(default_factory=list)
    mitre_tactics: list[dict] = field(default_factory=list)
    ioc_matches: list[IOCMatch] = field(default_factory=list)
    risk_factors: dict = field(default_factory=dict)
    enrichment_time_ms: float = 0


#  Threat Intelligence Feeds 

class ThreatFeedManager:
    """Manages external threat intelligence feeds (OTX, VirusTotal, AbuseIPDB)."""

    def __init__(self):
        self._feeds: dict[str, dict] = {
            "alienvault_otx": {
                "name": "AlienVault OTX",
                "enabled": True,
                "api_key": "",
                "base_url": "https://otx.alienvault.com/api/v1",
                "last_sync": 0,
                "ioc_count": 0,
                "status": "configured",
                "description": "Open Threat Exchange - community-driven threat intelligence",
                "ioc_types": ["ip", "domain", "url", "file_hash"],
            },
            "virustotal": {
                "name": "VirusTotal",
                "enabled": True,
                "api_key": "",
                "base_url": "https://www.virustotal.com/api/v3",
                "last_sync": 0,
                "ioc_count": 0,
                "status": "configured",
                "description": "File, URL, IP, and domain malware scanning",
                "ioc_types": ["ip", "domain", "url", "file_hash"],
            },
            "abuseipdb": {
                "name": "AbuseIPDB",
                "enabled": True,
                "api_key": "",
                "base_url": "https://api.abuseipdb.com/api/v2",
                "last_sync": 0,
                "ioc_count": 0,
                "status": "configured",
                "description": "IP reputation and abuse reporting database",
                "ioc_types": ["ip"],
            },
            "misp": {
                "name": "MISP",
                "enabled": False,
                "api_key": "",
                "base_url": "",
                "last_sync": 0,
                "ioc_count": 0,
                "status": "not_configured",
                "description": "Malware Information Sharing Platform",
                "ioc_types": ["ip", "domain", "url", "file_hash", "email"],
            },
        }
        self._feed_iocs: dict[str, list[dict]] = {}  # feed_name -> IOCs
        self._query_count = 0
        self._cache_hits = 0

    def configure_feed(self, feed_name: str, api_key: str, base_url: str = "") -> dict:
        """Configure an external threat feed with API credentials."""
        feed = self._feeds.get(feed_name)
        if not feed:
            return {"error": f"Unknown feed: {feed_name}"}
        feed["api_key"] = api_key
        if base_url:
            feed["base_url"] = base_url
        feed["status"] = "configured"
        return {"status": "ok", "feed": feed["name"], "message": "Feed configured successfully"}

    def query_ioc(self, ioc_type: str, value: str) -> dict:
        """Query all enabled feeds for an IOC."""
        self._query_count += 1
        results = {}

        # Simulate feed queries (in production, make actual API calls)
        for feed_name, feed in self._feeds.items():
            if not feed["enabled"] or not feed["api_key"]:
                continue
            if ioc_type not in feed["ioc_types"]:
                continue

            # Simulated response based on known malicious IPs
            if ioc_type == "ip" and value in ["185.220.101.1", "185.220.101.2", "203.0.113.45"]:
                results[feed_name] = {
                    "found": True,
                    "reputation": "malicious",
                    "confidence": 95,
                    "reports": 42,
                    "first_seen": "2024-01-15",
                    "last_seen": "2026-08-28",
                    "tags": ["tor", "proxy", "scanner"],
                    "source": feed["name"],
                }
            elif ioc_type == "ip" and value.startswith("10."):
                results[feed_name] = {
                    "found": False,
                    "reputation": "internal",
                    "confidence": 100,
                    "reports": 0,
                    "tags": ["rfc1918"],
                    "source": feed["name"],
                }
            else:
                results[feed_name] = {
                    "found": False,
                    "reputation": "clean",
                    "confidence": 80,
                    "reports": 0,
                    "tags": [],
                    "source": feed["name"],
                }

        return {
            "ioc_type": ioc_type,
            "value": value,
            "feed_results": results,
            "feeds_queried": len(results),
            "malicious_count": sum(1 for r in results.values() if r.get("reputation") == "malicious"),
        }

    def sync_feed(self, feed_name: str) -> dict:
        """Simulate syncing IOCs from a feed."""
        feed = self._feeds.get(feed_name)
        if not feed:
            return {"error": f"Unknown feed: {feed_name}"}

        # Simulate syncing IOCs
        import random
        ioc_count = random.randint(100, 5000)
        feed["last_sync"] = time.time()
        feed["ioc_count"] += ioc_count
        feed["status"] = "synced"

        return {
            "status": "ok",
            "feed": feed["name"],
            "synced_count": ioc_count,
            "total_iocs": feed["ioc_count"],
            "last_sync": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(feed["last_sync"])),
        }

    def get_feed_status(self) -> list[dict]:
        """Get status of all configured feeds."""
        return [
            {
                "name": feed["name"],
                "enabled": feed["enabled"],
                "status": feed["status"],
                "ioc_count": feed["ioc_count"],
                "last_sync": feed["last_sync"],
                "last_sync_human": (
                    time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(feed["last_sync"]))
                    if feed["last_sync"] else "Never"
                ),
                "api_key_set": bool(feed["api_key"]),
                "description": feed["description"],
            }
            for feed in self._feeds.values()
        ]

    def get_stats(self) -> dict:
        enabled = sum(1 for f in self._feeds.values() if f["enabled"])
        configured = sum(1 for f in self._feeds.values() if f["api_key"])
        total_iocs = sum(f["ioc_count"] for f in self._feeds.values())
        return {
            "total_feeds": len(self._feeds),
            "enabled_feeds": enabled,
            "configured_feeds": configured,
            "total_iocs": total_iocs,
            "queries_today": self._query_count,
            "feeds": self.get_feed_status(),
        }


# Singleton
threat_feed_manager = ThreatFeedManager()


class ThreatIntelligenceEngine:
    """Enriches alerts with threat intelligence context."""

    def __init__(self):
        self._ip_cache: dict[str, dict] = {}
        self._enrichment_count = 0
        self._total_time_ms = 0
        self._custom_iocs: dict[str, dict] = {}  # value -> IOC data

    def enrich_alert(self, alert_data: dict) -> ThreatContext:
        """Enrich an alert with full threat intelligence context."""
        start = time.time()
        ctx = ThreatContext()

        # 1. IP reputation lookup
        source_ip = alert_data.get("source_ip", "")
        if source_ip:
            ctx.source_ip_reputation = self.lookup_ip(source_ip)
            if ctx.source_ip_reputation:
                ctx.risk_factors["ip_reputation"] = ctx.source_ip_reputation.get("risk", 0)

        # 2. MITRE ATT&CK mapping
        category = alert_data.get("category", "")
        description = alert_data.get("description", "")
        mitre_id = alert_data.get("mitre_technique", "")
        ctx.mitre_techniques, ctx.mitre_tactics = self.map_mitre(category, description, mitre_id)

        # 3. IOC matching
        ctx.ioc_matches = self.match_iocs(alert_data)

        # 4. Compute composite risk
        ctx.risk_factors["category_severity"] = self._category_risk(category)
        ctx.risk_factors["confidence"] = alert_data.get("confidence", 0.5)
        ctx.risk_factors["asset_criticality"] = alert_data.get("asset_criticality", 0.5)
        ctx.risk_factors["correlation"] = alert_data.get("correlation_score", 0)

        elapsed = (time.time() - start) * 1000
        ctx.enrichment_time_ms = round(elapsed, 2)
        self._enrichment_count += 1
        self._total_time_ms += elapsed

        return ctx

    def lookup_ip(self, ip: str) -> Optional[dict]:
        """Look up IP reputation."""
        if ip in self._ip_cache:
            return self._ip_cache[ip]

        # Check known malicious IPs
        for known_ip, data in KNOWN_MALICIOUS_IPS.items():
            if "/" not in known_ip and ip == known_ip:
                self._ip_cache[ip] = data
                return data

        # Check CIDR ranges
        for cidr, data in KNOWN_MALICIOUS_IPS.items():
            if "/" in cidr and self._ip_in_cidr(ip, cidr):
                self._ip_cache[ip] = data
                return data

        # Check custom IOCs
        if ip in self._custom_iocs:
            return self._custom_iocs[ip]

        # Default: unknown reputation
        result = {"reputation": "unknown", "threat_type": "none", "risk": 0.3, "source": "default"}
        self._ip_cache[ip] = result
        return result

    def map_mitre(self, category: str, description: str, mitre_id: str = "") -> tuple[list[dict], list[dict]]:
        """Map alert category and description to MITRE ATT&CK techniques."""
        techniques = []
        tactics = set()

        # Direct MITRE ID match
        if mitre_id and mitre_id in MITRE_TECHNIQUES:
            tech = MITRE_TECHNIQUES[mitre_id]
            techniques.append({"id": mitre_id, **tech})
            tactics.add(tech["tactic"])

        # Category-based mapping
        category_map = {
            "malware": ["T1486", "T1059.001", "T1055"],
            "ransomware": ["T1486", "T1490", "T1489"],
            "credential_access": ["T1003", "T1003.001", "T1110"],
            "brute_force": ["T1110"],
            "lateral_movement": ["T1021", "T1021.002", "T1210"],
            "data_exfiltration": ["T1048", "T1041"],
            "phishing": ["T1566", "T1204"],
            "initial_access": ["T1190", "T1133"],
            "command_and_control": ["T1071", "T1572"],
            "reconnaissance": ["T1595", "T1046"],
            "persistence": ["T1053", "T1098"],
            "privilege_escalation": ["T1068"],
            "defense_evasion": ["T1070", "T1562", "T1497"],
        }

        cat_lower = category.lower().replace(" ", "_")
        for key, tech_ids in category_map.items():
            if key in cat_lower or key in description.lower():
                for tid in tech_ids:
                    if tid in MITRE_TECHNIQUES and not any(t["id"] == tid for t in techniques):
                        tech = MITRE_TECHNIQUES[tid]
                        techniques.append({"id": tid, **tech})
                        tactics.add(tech["tactic"])

        # Description keyword matching
        desc_lower = description.lower()
        keyword_map = {
            "powershell": "T1059.001",
            "mimikatz": "T1003.001",
            "lsass": "T1003.001",
            "rdp": "T1021.001",
            "smb": "T1021.002",
            "scheduled task": "T1053",
            "wmi": "T1047",
            "screen capture": "T1113",
            "brute force": "T1110",
            "credential dump": "T1003",
        }
        for keyword, tid in keyword_map.items():
            if keyword in desc_lower and tid in MITRE_TECHNIQUES:
                if not any(t["id"] == tid for t in techniques):
                    tech = MITRE_TECHNIQUES[tid]
                    techniques.append({"id": tid, **tech})
                    tactics.add(tech["tactic"])

        tactic_list = [{"name": t, **MITRE_TACTICS.get(t, {})} for t in tactics]
        return techniques, tactic_list

    def match_iocs(self, alert_data: dict) -> list[IOCMatch]:
        """Match alert data against known IOCs."""
        matches = []
        text = f"{alert_data.get('description', '')} {alert_data.get('title', '')}".lower()

        for value, data in self._custom_iocs.items():
            if value.lower() in text:
                matches.append(IOCMatch(
                    ioc_type=data.get("type", "unknown"),
                    value=value,
                    reputation=data.get("reputation", "unknown"),
                    threat_type=data.get("threat_type", "unknown"),
                    risk_score=data.get("risk", 0.5),
                    source=data.get("source", "custom"),
                    tags=data.get("tags", []),
                ))

        return matches

    def add_ioc(self, ioc_type: str, value: str, reputation: str = "malicious",
                threat_type: str = "unknown", risk: float = 0.7, source: str = "manual",
                tags: Optional[list[str]] = None):
        """Add a custom IOC to the database."""
        self._custom_iocs[value] = {
            "type": ioc_type,
            "reputation": reputation,
            "threat_type": threat_type,
            "risk": risk,
            "source": source,
            "tags": tags or [],
        }

    def get_stats(self) -> dict:
        return {
            "enrichment_count": self._enrichment_count,
            "avg_enrichment_time_ms": round(
                self._total_time_ms / max(self._enrichment_count, 1), 2
            ),
            "known_malicious_ips": len(KNOWN_MALICIOUS_IPS),
            "custom_iocs": len(self._custom_iocs),
            "mitre_techniques": len(MITRE_TECHNIQUES),
            "mitre_tactics": len(MITRE_TACTICS),
            "ip_cache_size": len(self._ip_cache),
        }

    @staticmethod
    def _category_risk(category: str) -> float:
        risk_map = {
            "malware": 0.9, "ransomware": 0.95, "credential_access": 0.85,
            "data_exfiltration": 0.8, "lateral_movement": 0.75, "brute_force": 0.6,
            "command_and_control": 0.7, "initial_access": 0.5, "phishing": 0.55,
            "reconnaissance": 0.3, "persistence": 0.65, "privilege_escalation": 0.8,
        }
        return risk_map.get(category.lower().replace(" ", "_"), 0.5)

    @staticmethod
    def _ip_in_cidr(ip: str, cidr: str) -> bool:
        try:
            ip_parts = [int(x) for x in ip.split(".")]
            network, prefix = cidr.split("/")
            net_parts = [int(x) for x in network.split(".")]
            prefix = int(prefix)
            ip_int = (ip_parts[0] << 24) + (ip_parts[1] << 16) + (ip_parts[2] << 8) + ip_parts[3]
            net_int = (net_parts[0] << 24) + (net_parts[1] << 16) + (net_parts[2] << 8) + net_parts[3]
            mask = (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF
            return (ip_int & mask) == (net_int & mask)
        except Exception as exc:
            logger.error(f"Error in threat_intel: {exc}")
            return False


# Singleton
threat_intel = ThreatIntelligenceEngine()
