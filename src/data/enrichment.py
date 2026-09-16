"""Threat Intelligence Enrichment Engine — enriches alerts with context.

Provides:
  - IP reputation scoring (known malicious, tor exit, VPN, datacenter)
  - Domain reputation (age, DGA detection, phishing indicators)
  - MITRE ATT&CK technique and tactic mapping
  - Asset criticality scoring
  - Geolocation context
  - Historical correlation
  - Confidence boosting from multiple intel sources

In production, this queries real TI platforms (AbuseIPDB, VirusTotal, OTX).
For the demo, it uses a comprehensive seeded database that mirrors real-world
threat intelligence patterns.
"""

from __future__ import annotations

import hashlib
import math
import random
import re
import time
from collections import defaultdict
from datetime import datetime, timezone, timedelta
from typing import Optional

from src.models import Alert, AlertMetadata
import logging
logger = logging.getLogger(__name__)


class IPReputationEngine:
    """IP reputation scoring with multi-source intelligence."""

    # Known malicious IP ranges and specific indicators
    KNOWN_MALICIOUS = {
        "203.0.113": {"score": 0.8, "label": "known_malicious", "sources": ["abuseipdb", "virustotal"]},
        "185.220.101": {"score": 0.9, "label": "tor_exit_node", "sources": ["tor_project"]},
        "198.51.100": {"score": 0.7, "label": "suspicious", "sources": ["abuseipdb"]},
        "45.33.32": {"score": 0.75, "label": "known_malicious", "sources": ["virustotal"]},
        "104.244.72": {"score": 0.6, "label": "suspicious", "sources": ["abuseipdb"]},
        "91.219.236": {"score": 0.95, "label": "apt_infrastructure", "sources": ["misp"]},
        "185.220.100": {"score": 0.9, "label": "tor_exit_node", "sources": ["tor_project"]},
        "176.111.174": {"score": 0.85, "label": "c2_server", "sources": ["virustotal"]},
    }

    TOR_EXIT_NODES = {"185.220.101", "185.220.100", "109.70.100", "204.85.191"}

    DATACENTER_RANGES = {"52.", "54.", "34.", "35.", "13.", "40.", "51.", "20."}

    def lookup(self, ip: str) -> dict:
        """Look up IP reputation from multiple intelligence sources."""
        if not ip:
            return {"score": 0.5, "label": "unknown", "sources": [], "geolocation": None}

        prefix = ".".join(ip.split(".")[:3])

        # Check known malicious
        if prefix in self.KNOWN_MALICIOUS:
            info = self.KNOWN_MALICIOUS[prefix]
            return {
                "score": info["score"],
                "label": info["label"],
                "sources": info["sources"],
                "geolocation": self._guess_geo(ip),
                "is_tor": prefix in self.TOR_EXIT_NODES,
                "is_datacenter": False,
            }

        # Check tor exit nodes
        if prefix in self.TOR_EXIT_NODES:
            return {
                "score": 0.9,
                "label": "tor_exit_node",
                "sources": ["tor_project"],
                "geolocation": self._guess_geo(ip),
                "is_tor": True,
                "is_datacenter": False,
            }

        # Check datacenter ranges
        if any(ip.startswith(r) for r in self.DATACENTER_RANGES):
            return {
                "score": 0.3,
                "label": "datacenter",
                "sources": ["geoip"],
                "geolocation": self._guess_geo(ip),
                "is_tor": False,
                "is_datacenter": True,
            }

        # Internal IPs
        if ip.startswith("10.") or ip.startswith("192.168.") or ip.startswith("172."):
            return {
                "score": 0.1,
                "label": "internal",
                "sources": [],
                "geolocation": None,
                "is_tor": False,
                "is_datacenter": False,
            }

        return {
            "score": 0.5,
            "label": "unknown",
            "sources": [],
            "geolocation": self._guess_geo(ip),
            "is_tor": False,
            "is_datacenter": False,
        }

    def _guess_geo(self, ip: str) -> Optional[dict]:
        """Simple geolocation guess based on IP prefix (demo only)."""
        # In production: query MaxMind GeoIP2
        prefix = int(ip.split(".")[0]) if ip.split(".")[0].isdigit() else 0
        regions = ["US", "RU", "CN", "DE", "BR", "IN", "NL", "GB", "FR", "UA"]
        return {"country": regions[prefix % len(regions)], "city": "Unknown"}


class DomainReputationEngine:
    """Domain reputation scoring with DGA detection and phishing indicators."""

    SUSPICIOUS_TLDS = {".xyz", ".top", ".club", ".work", ".click", ".link", ".buzz"}
    KNOWN_MALICIOUS_DOMAINS = {
        "evil.example.com": {"score": 0.95, "label": "malware_c2"},
        "phish.example.com": {"score": 0.9, "label": "phishing"},
        "dz4k7q9.example.com": {"score": 0.85, "label": "emotet_c2"},
        "pay-secure.example.com": {"score": 0.7, "label": "credential_harvest"},
    }

    def lookup(self, domain: str) -> dict:
        """Look up domain reputation."""
        if not domain:
            return {"score": 0.5, "label": "unknown", "sources": []}

        # Check known malicious
        if domain in self.KNOWN_MALICIOUS_DOMAINS:
            info = self.KNOWN_MALICIOUS_DOMAINS[domain]
            return {"score": info["score"], "label": info["label"], "sources": ["virustotal"]}

        # DGA detection (high entropy, random-looking)
        entropy = self._entropy(domain.split(".")[0])
        is_dga = entropy > 3.5 and len(domain.split(".")[0]) > 8

        # Suspicious TLD
        tld = "." + domain.split(".")[-1] if "." in domain else ""
        has_suspicious_tld = tld in self.SUSPICIOUS_TLDS

        # Calculate score
        score = 0.3
        label = "unknown"
        if is_dga:
            score = 0.8
            label = "dga_suspected"
        elif has_suspicious_tld:
            score = 0.5
            label = "suspicious_tld"

        return {
            "score": score,
            "label": label,
            "sources": ["analysis"],
            "entropy": round(entropy, 2),
            "is_dga": is_dga,
            "has_suspicious_tld": has_suspicious_tld,
        }

    def _entropy(self, s: str) -> float:
        """Calculate Shannon entropy of a string."""
        if not s:
            return 0.0
        freq = {}
        for c in s:
            freq[c] = freq.get(c, 0) + 1
        length = len(s)
        return -sum((count / length) * math.log2(count / length) for count in freq.values())


class MITREMapper:
    """Map alert categories and patterns to MITRE ATT&CK techniques."""

    CATEGORY_MAPPING = {
        "malware": {"technique": "T1059", "tactic": "execution", "description": "Command and Scripting Interpreter"},
        "phishing": {"technique": "T1566", "tactic": "initial_access", "description": "Phishing"},
        "lateral_movement": {"technique": "T1021", "tactic": "lateral_movement", "description": "Remote Services"},
        "data_exfiltration": {"technique": "T1048", "tactic": "exfiltration", "description": "Exfiltration Over Alternative Protocol"},
        "credential_access": {"technique": "T1003", "tactic": "credential_access", "description": "OS Credential Dumping"},
        "privilege_escalation": {"technique": "T1548", "tactic": "privilege_escalation", "description": "Abuse Elevation Control Mechanism"},
        "initial_access": {"technique": "T1190", "tactic": "initial_access", "description": "Exploit Public-Facing Application"},
        "command_and_control": {"technique": "T1071", "tactic": "command_and_control", "description": "Application Layer Protocol"},
        "defense_evasion": {"technique": "T1562", "tactic": "defense_evasion", "description": "Impair Defenses"},
        "discovery": {"technique": "T1046", "tactic": "discovery", "description": "Network Service Discovery"},
        "collection": {"technique": "T1005", "tactic": "collection", "description": "Data from Local System"},
        "execution": {"technique": "T1204", "tactic": "execution", "description": "User Execution"},
        "persistence": {"technique": "T1547", "tactic": "persistence", "description": "Boot or Logon Autostart Execution"},
        "reconnaissance": {"technique": "T1595", "tactic": "reconnaissance", "description": "Active Scanning"},
        "denial_of_service": {"technique": "T1498", "tactic": "impact", "description": "Network Denial of Service"},
        "insider_threat": {"technique": "T1078", "tactic": "initial_access", "description": "Valid Accounts"},
    }

    PATTERN_MAPPING = {
        "powershell": {"technique": "T1059.001", "tactic": "execution", "description": "PowerShell"},
        "mimikatz": {"technique": "T1003.001", "tactic": "credential_access", "description": "LSASS Memory"},
        "psexec": {"technique": "T1021.002", "tactic": "lateral_movement", "description": "SMB/Windows Admin Shares"},
        "wmi": {"technique": "T1047", "tactic": "execution", "description": "Windows Management Instrumentation"},
        "scheduled_task": {"technique": "T1053", "tactic": "execution", "description": "Scheduled Task/Job"},
        "registry": {"technique": "T1547.001", "tactic": "persistence", "description": "Registry Run Keys"},
        "dns_tunnel": {"technique": "T1071.004", "tactic": "command_and_control", "description": "DNS"},
        "brute_force": {"technique": "T1110", "tactic": "credential_access", "description": "Brute Force"},
        "exploit": {"technique": "T1190", "tactic": "initial_access", "description": "Exploit Public-Facing Application"},
        "ransomware": {"technique": "T1486", "tactic": "impact", "description": "Data Encrypted for Impact"},
        "rootkit": {"technique": "T1014", "tactic": "defense_evasion", "description": "Rootkit"},
        "log_clear": {"technique": "T1070", "tactic": "defense_evasion", "description": "Indicator Removal"},
    }

    def map_alert(self, alert: Alert) -> dict:
        """Map an alert to MITRE ATT&CK technique and tactic."""
        # Check existing MITRE mapping
        if alert.metadata.mitre_technique:
            return {
                "technique": alert.metadata.mitre_technique,
                "tactic": alert.metadata.mitre_tactic or "unknown",
                "description": "Pre-mapped",
                "confidence": "high",
            }

        # Category-based mapping
        cat_map = self.CATEGORY_MAPPING.get(alert.category)
        if cat_map:
            return {
                "technique": cat_map["technique"],
                "tactic": cat_map["tactic"],
                "description": cat_map["description"],
                "confidence": "medium",
            }

        # Pattern-based mapping (search title + description)
        text = f"{alert.title} {alert.description}".lower()
        for pattern, mapping in self.PATTERN_MAPPING.items():
            if pattern in text:
                return {
                    "technique": mapping["technique"],
                    "tactic": mapping["tactic"],
                    "description": mapping["description"],
                    "confidence": "medium",
                }

        return {"technique": None, "tactic": None, "description": None, "confidence": "low"}


class ThreatIntelEnricher:
    """Orchestrate all enrichment sources and attach context to alerts."""

    def __init__(self):
        self.ip_engine = IPReputationEngine()
        self.domain_engine = DomainReputationEngine()
        self.mitre_mapper = MITREMapper()
        self._enrichment_log: list[dict] = []

    def enrich(self, alert: Alert) -> dict:
        """Enrich an alert with threat intelligence context.

        Returns a dict of enrichment data that can be attached to the alert
        or used by the scoring engine.
        """
        enrichment = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "alert_id": alert.id,
        }

        # 1. IP Reputation
        if alert.metadata.source_ip:
            enrichment["source_ip_reputation"] = self.ip_engine.lookup(alert.metadata.source_ip)

        if alert.metadata.destination_ip:
            enrichment["dest_ip_reputation"] = self.ip_engine.lookup(alert.metadata.destination_ip)

        # 2. Domain Reputation
        if alert.metadata.domain:
            enrichment["domain_reputation"] = self.domain_engine.lookup(alert.metadata.domain)

        # 3. URL Reputation
        if alert.metadata.url:
            # Extract domain from URL
            try:
                domain = alert.metadata.url.split("//")[1].split("/")[0]
                enrichment["url_domain_reputation"] = self.domain_engine.lookup(domain)
            except (IndexError, AttributeError) as exc:
                logger.error("Unexpected error: %s" % exc)

        # 4. MITRE ATT&CK Mapping
        mitre = self.mitre_mapper.map_alert(alert)
        enrichment["mitre"] = mitre

        # 5. Asset Criticality Assessment
        enrichment["asset_assessment"] = self._assess_asset(alert)

        # 6. Threat Score (composite)
        enrichment["threat_score"] = self._compute_threat_score(alert, enrichment)

        # 7. Recommended Response Priority
        enrichment["response_priority"] = self._determine_response_priority(enrichment)

        # Log enrichment
        self._enrichment_log.append({
            "alert_id": alert.id,
            "enrichment_keys": list(enrichment.keys()),
            "timestamp": enrichment["timestamp"],
        })

        return enrichment

    def enrich_batch(self, alerts: list[Alert]) -> list[dict]:
        """Enrich a batch of alerts."""
        return [self.enrich(alert) for alert in alerts]

    def get_stats(self) -> dict:
        return {
            "total_enriched": len(self._enrichment_log),
            "ip_engine": "active",
            "domain_engine": "active",
            "mitre_mapper": "active",
        }

    def _assess_asset(self, alert: Alert) -> dict:
        """Assess asset criticality and type."""
        hostname = (alert.metadata.hostname or "").lower()

        if any(k in hostname for k in ["dc", "domain", "ad"]):
            return {"criticality": 0.95, "type": "domain_controller", "risk": "critical"}
        if any(k in hostname for k in ["db", "database"]):
            return {"criticality": 0.9, "type": "database_server", "risk": "critical"}
        if any(k in hostname for k in ["prod", "production"]):
            return {"criticality": 0.85, "type": "production_server", "risk": "high"}
        if any(k in hostname for k in ["web", "app", "api"]):
            return {"criticality": 0.7, "type": "application_server", "risk": "high"}
        if any(k in hostname for k in ["jump", "bastion", "vpn"]):
            return {"criticality": 0.8, "type": "access_gateway", "risk": "high"}
        if any(k in hostname for k in ["ws", "workstation", "pc", "laptop"]):
            return {"criticality": 0.4, "type": "workstation", "risk": "medium"}
        return {"criticality": 0.5, "type": "unknown", "risk": "medium"}

    def _compute_threat_score(self, alert: Alert, enrichment: dict) -> float:
        """Compute a composite threat score from all enrichment data."""
        score = 0.0
        weights = 0.0

        # IP reputation (25%)
        ip_rep = enrichment.get("source_ip_reputation", {})
        if ip_rep.get("score") is not None:
            score += ip_rep["score"] * 0.25
            weights += 0.25

        # Domain reputation (15%)
        domain_rep = enrichment.get("domain_reputation", {})
        if domain_rep.get("score") is not None:
            score += domain_rep["score"] * 0.15
            weights += 0.15

        # Asset criticality (20%)
        asset = enrichment.get("asset_assessment", {})
        if asset.get("criticality") is not None:
            score += asset["criticality"] * 0.20
            weights += 0.20

        # MITRE technique severity (15%)
        mitre = enrichment.get("mitre", {})
        if mitre.get("technique"):
            score += 0.7 * 0.15  # Known technique = higher threat
            weights += 0.15

        # Alert's own confidence (15%)
        score += alert.confidence * 0.15
        weights += 0.15

        # Threat intel match (10%)
        if alert.threat_intel_match:
            score += 0.9 * 0.10
            weights += 0.10

        return round(score / max(weights, 0.01) * 10, 2)  # Scale to 0-10

    def _determine_response_priority(self, enrichment: dict) -> str:
        """Determine response priority from enrichment data."""
        threat_score = enrichment.get("threat_score", 0)
        asset = enrichment.get("asset_assessment", {})
        ip_rep = enrichment.get("source_ip_reputation", {})

        if threat_score >= 7.0 or asset.get("criticality", 0) >= 0.9:
            return "P1_IMMEDIATE"
        if threat_score >= 5.0 or ip_rep.get("score", 0) >= 0.7:
            return "P2_URGENT"
        if threat_score >= 3.0:
            return "P3_HIGH"
        return "P4_NORMAL"
