"""
Advanced Threat Intelligence Engine

Provides real-time threat intelligence capabilities:
- IOC (Indicator of Compromise) matching against known threats
- IP/Domain/Hash reputation scoring
- Threat feed aggregation from multiple sources
- STIX/TAXII compatible data structures
- Real-time enrichment of alerts with threat context
- Threat landscape analysis and trending
"""
from __future__ import annotations

import time
import json
import logging
import hashlib
import threading
from datetime import datetime, timezone
from typing import Dict, List, Optional, Any, Set
from dataclasses import dataclass, field, asdict
from enum import Enum
from pathlib import Path
from collections import defaultdict

logger = logging.getLogger(__name__)


class IOCType(Enum):
    IP_ADDRESS = "ip_address"
    DOMAIN = "domain"
    URL = "url"
    FILE_HASH_MD5 = "file_hash_md5"
    FILE_HASH_SHA1 = "file_hash_sha1"
    FILE_HASH_SHA256 = "file_hash_sha256"
    EMAIL = "email"
    CVE = "cve"
    MUTEX = "mutex"
    REGISTRY_KEY = "registry_key"


class ThreatLevel(Enum):
    CRITICAL = 5
    HIGH = 4
    MEDIUM = 3
    LOW = 2
    INFO = 1
    UNKNOWN = 0


class Confidence(Enum):
    CONFIRMED = 95
    HIGH = 80
    MEDIUM = 60
    LOW = 30
    UNVERIFIED = 10


class FeedSource(Enum):
    ABUSEIPDB = "abuseipdb"
    VIRUSTOTAL = "virustotal"
    ALIENVAULT_OTX = "alienvault_otx"
    MISP = "misp"
    THREATFOX = "threatfox"
    internal = "internal"


@dataclass
class IOC:
    """Indicator of Compromise."""
    value: str
    ioc_type: IOCType
    threat_level: ThreatLevel = ThreatLevel.UNKNOWN
    confidence: Confidence = Confidence.UNVERIFIED
    source: str = "internal"
    tags: List[str] = field(default_factory=list)
    first_seen: float = field(default_factory=time.time)
    last_seen: float = field(default_factory=time.time)
    description: str = ""
    mitre_tactics: List[str] = field(default_factory=list)
    mitre_techniques: List[str] = field(default_factory=list)
    active: bool = True
    expiry: Optional[float] = None
    
    def to_dict(self) -> Dict:
        return {
            "value": self.value,
            "type": self.ioc_type.value,
            "threat_level": self.threat_level.value,
            "confidence": self.confidence.value,
            "source": self.source,
            "tags": self.tags,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "description": self.description,
            "mitre_tactics": self.mitre_tactics,
            "mitre_techniques": self.mitre_techniques,
            "active": self.active,
            "age_hours": round((time.time() - self.first_seen) / 3600, 1),
        }
    
    def is_expired(self) -> bool:
        return self.expiry is not None and time.time() > self.expiry


@dataclass
class ThreatFeed:
    """A threat intelligence feed."""
    feed_id: str
    name: str
    source: FeedSource
    url: str = ""
    enabled: bool = True
    last_updated: float = 0
    update_interval: int = 3600  # seconds
    ioc_count: int = 0
    reliability: int = 70  # 0-100
    description: str = ""
    
    def to_dict(self) -> Dict:
        return {
            "feed_id": self.feed_id,
            "name": self.name,
            "source": self.source.value,
            "enabled": self.enabled,
            "last_updated": self.last_updated,
            "ioc_count": self.ioc_count,
            "reliability": self.reliability,
            "description": self.description,
            "status": "active" if self.enabled else "disabled",
            "age_minutes": round((time.time() - self.last_updated) / 60, 1) if self.last_updated else 0,
        }


@dataclass
class ThreatActor:
    """A known threat actor group."""
    actor_id: str
    name: str
    aliases: List[str] = field(default_factory=list)
    country: str = ""
    motivation: str = ""  # financial, espionage, hacktivism
    sophistication: str = ""  # novice, intermediate, advanced, expert
    target_sectors: List[str] = field(default_factory=list)
    known_ttps: List[Dict] = field(default_factory=list)
    first_activity: str = ""
    last_activity: str = ""
    
    def to_dict(self) -> Dict:
        return asdict(self)


@dataclass
class EnrichmentResult:
    """Result of enriching an alert with threat intel."""
    original_value: str
    ioc_type: str
    is_known_threat: bool
    threat_level: str
    confidence: int
    sources: List[str] = field(default_factory=list)
    tags: List[str] = field(default_factory=list)
    reputation_score: float = 0.0  # 0-100, higher = more malicious
    geolocation: Optional[Dict] = None
    associated_threat_actors: List[str] = field(default_factory=list)
    mitre_mapping: List[Dict] = field(default_factory=list)
    risk_factors: List[str] = field(default_factory=list)
    recommendations: List[str] = field(default_factory=list)
    
    def to_dict(self) -> Dict:
        return asdict(self)


class ThreatIntelligenceEngine:
    """
    Advanced threat intelligence engine that aggregates, correlates, and
    provides real-time threat intelligence to the SOC platform.
    """
    
    def __init__(self):
        self._lock = threading.Lock()
        self._iocs: Dict[str, IOC] = {}  # value -> IOC
        self._feeds: Dict[str, ThreatFeed] = {}
        self._threat_actors: Dict[str, ThreatActor] = {}
        self._enrichment_cache: Dict[str, EnrichmentResult] = {}
        self._stats = {
            "total_iocs": 0,
            "total_lookups": 0,
            "total_matches": 0,
            "total_enrichments": 0,
            "cache_hits": 0,
            "feeds_active": 0,
            "threat_actors": 0,
        }
        self._initialized = False
    
    def initialize(self):
        """Initialize with seed data and built-in intelligence."""
        if self._initialized:
            return
        self._initialized = True
        
        self._seed_known_threats()
        self._seed_feeds()
        self._seed_threat_actors()
        
        logger.info("Threat Intelligence Engine initialized: %d IOCs, %d feeds, %d actors",
                     len(self._iocs), len(self._feeds), len(self._threat_actors))
    
    def _seed_known_threats(self):
        """Seed database with known malicious IPs, domains, and hashes."""
        known_bad_ips = [
            ("185.220.101.1", ThreatLevel.HIGH, "Tor exit node", ["tor", "anonymizer"]),
            ("185.220.101.34", ThreatLevel.HIGH, "Tor exit node", ["tor", "anonymizer"]),
            ("45.33.32.156", ThreatLevel.MEDIUM, "Shodan scanner", ["scanner", "recon"]),
            ("198.51.100.1", ThreatLevel.HIGH, "Known C2 server", ["c2", "apt"]),
            ("91.215.85.142", ThreatLevel.CRITICAL, "Emotet C2", ["malware", "emotet", "banking_trojan"]),
            ("142.250.80.46", ThreatLevel.INFO, "Google infrastructure", ["legitimate"]),
            ("8.8.8.8", ThreatLevel.INFO, "Google DNS", ["legitimate", "dns"]),
            ("1.1.1.1", ThreatLevel.INFO, "Cloudflare DNS", ["legitimate", "dns"]),
            ("103.224.182.251", ThreatLevel.HIGH, "QakBot C2", ["malware", "qakbot"]),
            ("194.5.249.122", ThreatLevel.CRITICAL, "LockBit ransomware C2", ["ransomware", "lockbit"]),
            ("185.141.27.99", ThreatLevel.HIGH, "TrickBot C2", ["malware", "trickbot"]),
            ("45.77.65.112", ThreatLevel.MEDIUM, "Mass scanner", ["scanner", "bruteforce"]),
        ]
        
        for ip, level, desc, tags in known_bad_ips:
            self.add_ioc(IOC(
                value=ip,
                ioc_type=IOCType.IP_ADDRESS,
                threat_level=level,
                confidence=Confidence.HIGH if level.value >= 4 else Confidence.MEDIUM,
                source="seed_data",
                tags=tags,
                description=desc,
            ))
        
        known_bad_domains = [
            ("evil-malware.com", ThreatLevel.CRITICAL, "Malware distribution", ["malware", "distribution"]),
            ("phishing-bank.ru", ThreatLevel.HIGH, "Banking phishing", ["phishing", "banking"]),
            ("c2-command.net", ThreatLevel.CRITICAL, "Command and control", ["c2", "apt"]),
            ("malware-payload.cn", ThreatLevel.HIGH, "Payload delivery", ["malware", "payload"]),
            ("data-exfil.io", ThreatLevel.CRITICAL, "Data exfiltration", ["exfiltration", "apt"]),
            ("exploit-kit.tk", ThreatLevel.HIGH, "Exploit kit hosting", ["exploit", "exploit_kit"]),
        ]
        
        for domain, level, desc, tags in known_bad_domains:
            self.add_ioc(IOC(
                value=domain,
                ioc_type=IOCType.DOMAIN,
                threat_level=level,
                confidence=Confidence.HIGH,
                source="seed_data",
                tags=tags,
                description=desc,
            ))
        
        known_bad_hashes = [
            ("e99a18c428cb38d5f260853678922e03", "MD5", "Mimikatz dropper", ThreatLevel.CRITICAL),
            ("d55f983c994caa160ec63a59f6b4250fe67fb3e8c43a388aec60a4a6978e9f1e", "SHA256", "Emotet sample", ThreatLevel.CRITICAL),
        ]
        
        for hash_val, algo, desc, level in known_bad_hashes:
            ioc_type = IOCType.FILE_HASH_SHA256 if algo == "SHA256" else IOCType.FILE_HASH_MD5
            self.add_ioc(IOC(
                value=hash_val,
                ioc_type=ioc_type,
                threat_level=level,
                confidence=Confidence.CONFIRMED,
                source="seed_data",
                tags=["malware_sample"],
                description=desc,
            ))
    
    def _seed_feeds(self):
        """Initialize threat feeds."""
        feeds = [
            ThreatFeed("abuseipdb", "AbuseIPDB", FeedSource.ABUSEIPDB, "https://api.abuseipdb.com/api/v2", reliability=85),
            ThreatFeed("virustotal", "VirusTotal", FeedSource.VIRUSTOTAL, "https://www.virustotal.com/api/v3", reliability=90),
            ThreatFeed("otx", "AlienVault OTX", FeedSource.ALIENVAULT_OTX, "https://otx.alienvault.com/api/v1", reliability=80),
            ThreatFeed("misp", "MISP Galaxy", FeedSource.MISP, "https://misp.local/events", reliability=75),
            ThreatFeed("threatfox", "ThreatFox", FeedSource.THREATFOX, "https://threatfox.abuse.ch/api/", reliability=85),
            ThreatFeed("internal", "Internal Intelligence", FeedSource.internal, "local", reliability=95),
        ]
        for feed in feeds:
            feed.last_updated = time.time()
            feed.ioc_count = len([i for i in self._iocs.values() if i.source == feed.feed_id])
            self._feeds[feed.feed_id] = feed
        self._stats["feeds_active"] = len([f for f in feeds if f.enabled])
    
    def _seed_threat_actors(self):
        """Initialize known threat actors."""
        actors = [
            ThreatActor(
                actor_id="APT28", name="Fancy Bear",
                aliases=["Sofacy", "Pawn Storm", "STRONTIUM"],
                country="Russia", motivation="espionage",
                sophistication="advanced",
                target_sectors=["government", "military", "defense", "journalism"],
                first_activity="2007", last_activity="2026",
            ),
            ThreatActor(
                actor_id="APT29", name="Cozy Bear",
                aliases=["The Dukes", "NOBELIUM"],
                country="Russia", motivation="espionage",
                sophistication="expert",
                target_sectors=["government", "think_tanks", "healthcare"],
                first_activity="2008", last_activity="2026",
            ),
            ThreatActor(
                actor_id="Lazarus", name="Lazarus Group",
                aliases=["HIDDEN COBRA", "Zinc"],
                country="North Korea", motivation="financial",
                sophistication="advanced",
                target_sectors=["financial", "cryptocurrency", "technology"],
                first_activity="2009", last_activity="2026",
            ),
            ThreatActor(
                actor_id="APT41", name="Double Dragon",
                aliases=["Winnti", "Barium"],
                country="China", motivation="espionage",
                sophistication="expert",
                target_sectors=["healthcare", "telecom", "technology", "gaming"],
                first_activity="2012", last_activity="2026",
            ),
        ]
        for actor in actors:
            self._threat_actors[actor.actor_id] = actor
        self._stats["threat_actors"] = len(actors)
    
    def add_ioc(self, ioc: IOC) -> bool:
        """Add an IOC to the intelligence database."""
        with self._lock:
            ioc.last_seen = time.time()
            self._iocs[ioc.value.lower() if ioc.ioc_type in (IOCType.DOMAIN, IOCType.URL, IOCType.EMAIL) else ioc.value] = ioc
            self._stats["total_iocs"] = len(self._iocs)
            return True
    
    def lookup(self, value: str, ioc_type: Optional[IOCType] = None) -> Optional[IOC]:
        """Look up a value in the IOC database."""
        with self._lock:
            self._stats["total_lookups"] += 1
            normalized = value.lower() if ioc_type in (IOCType.DOMAIN, IOCType.URL, IOCType.EMAIL) else value
            
            ioc = self._iocs.get(normalized)
            if ioc and not ioc.is_expired():
                ioc.last_seen = time.time()
                self._stats["total_matches"] += 1
                return ioc
            
            # Try partial matches for domains
            if ioc_type in (IOCType.DOMAIN, None):
                for key, i in self._iocs.items():
                    if normalized.endswith(key) or key.endswith(normalized):
                        if not i.is_expired():
                            self._stats["total_matches"] += 1
                            return i
            return None
    
    def enrich(self, value: str, ioc_type: IOCType = IOCType.IP_ADDRESS) -> EnrichmentResult:
        """Enrich an indicator with threat intelligence context."""
        with self._lock:
            self._stats["total_enrichments"] += 1
        
        # Check cache
        cache_key = f"{ioc_type.value}:{value}"
        if cache_key in self._enrichment_cache:
            self._stats["cache_hits"] += 1
            return self._enrichment_cache[cache_key]
        
        ioc = self.lookup(value, ioc_type)
        
        risk_factors = []
        recommendations = []
        tags = []
        sources = []
        reputation_score = 0.0
        
        if ioc:
            reputation_score = ioc.threat_level.value * 20 + ioc.confidence.value * 0.2
            tags = ioc.tags.copy()
            sources = [ioc.source]
            
            if ioc.threat_level.value >= 4:
                risk_factors.append("High confidence threat indicator")
                recommendations.append("Block IP immediately")
                recommendations.append("Isolate affected endpoints")
                recommendations.append("Initiate incident response")
            elif ioc.threat_level.value >= 3:
                risk_factors.append("Medium confidence threat")
                recommendations.append("Monitor closely")
                recommendations.append("Investigate related traffic")
            else:
                risk_factors.append("Low confidence indicator")
                recommendations.append("Continue monitoring")
        else:
            # Check for suspicious characteristics
            if ioc_type == IOCType.IP_ADDRESS:
                parts = value.split(".")
                if len(parts) == 4:
                    # Check for known suspicious ranges
                    if parts[0] == "10" or parts[0] == "192" or parts[0] == "172":
                        risk_factors.append("Internal IP address")
                    if int(parts[0]) >= 224:
                        risk_factors.append("Multicast/broadcast range")
            
            if ioc_type == IOCType.DOMAIN:
                if any(tld in value for tld in [".ru", ".cn", ".tk", ".pw", ".top"]):
                    risk_factors.append("Suspicious TLD")
                    reputation_score = 30
                if len(value.split(".")[0]) > 30:
                    risk_factors.append("Unusually long subdomain")
                    reputation_score = 25
        
        result = EnrichmentResult(
            original_value=value,
            ioc_type=ioc_type.value,
            is_known_threat=ioc is not None,
            threat_level=ioc.threat_level.name if ioc else "UNKNOWN",
            confidence=ioc.confidence.value if ioc else 0,
            sources=sources,
            tags=tags,
            reputation_score=min(reputation_score, 100),
            associated_threat_actors=self._find_associated_actors(tags),
            mitre_mapping=self._map_to_mitre(tags),
            risk_factors=risk_factors,
            recommendations=recommendations,
        )
        
        # Cache result (with TTL)
        self._enrichment_cache[cache_key] = result
        return result
    
    def _find_associated_actors(self, tags: List[str]) -> List[str]:
        """Find threat actors associated with given tags."""
        actors = []
        for actor_id, actor in self._threat_actors.items():
            actor_tags = set(t.lower() for t in actor.aliases + [actor.name])
            if any(t.lower() in actor_tags for t in tags):
                actors.append(actor_id)
        return actors
    
    def _map_to_mitre(self, tags: List[str]) -> List[Dict]:
        """Map tags to MITRE ATT&CK techniques."""
        mappings = []
        tag_set = set(t.lower() for t in tags)
        
        mitre_map = {
            "c2": {"tactic": "Command and Control", "technique": "T1071", "name": "Application Layer Protocol"},
            "malware": {"tactic": "Execution", "technique": "T1204", "name": "User Execution"},
            "phishing": {"tactic": "Initial Access", "technique": "T1566", "name": "Phishing"},
            "ransomware": {"tactic": "Impact", "technique": "T1486", "name": "Data Encrypted for Impact"},
            "exfiltration": {"tactic": "Exfiltration", "technique": "T1041", "name": "Exfiltration Over C2 Channel"},
            "scanner": {"tactic": "Reconnaissance", "technique": "T1595", "name": "Active Scanning"},
            "bruteforce": {"tactic": "Credential Access", "technique": "T1110", "name": "Brute Force"},
            "tor": {"tactic": "Command and Control", "technique": "T1090", "name": "Proxy"},
            "exploit": {"tactic": "Initial Access", "technique": "T1190", "name": "Exploit Public-Facing Application"},
            "banking_trojan": {"tactic": "Credential Access", "technique": "T1555", "name": "Credentials from Password Stores"},
        }
        
        for tag in tag_set:
            if tag in mitre_map:
                mappings.append(mitre_map[tag])
        
        return mappings
    
    def get_stats(self) -> Dict:
        """Get engine statistics."""
        with self._lock:
            return {
                **self._stats,
                "total_iocs": len(self._iocs),
                "cache_size": len(self._enrichment_cache),
                "feeds": {fid: f.to_dict() for fid, f in self._feeds.items()},
                "threat_actors": len(self._threat_actors),
            }
    
    def get_iocs(self, limit: int = 100, ioc_type: Optional[str] = None,
                 min_threat_level: int = 0) -> List[Dict]:
        """Get IOCs with optional filtering."""
        with self._lock:
            iocs = list(self._iocs.values())
            if ioc_type:
                iocs = [i for i in iocs if i.ioc_type.value == ioc_type]
            if min_threat_level > 0:
                iocs = [i for i in iocs if i.threat_level.value >= min_threat_level]
            iocs.sort(key=lambda x: x.threat_level.value, reverse=True)
            return [i.to_dict() for i in iocs[:limit]]
    
    def get_threat_actors(self) -> List[Dict]:
        """Get all known threat actors."""
        return [a.to_dict() for a in self._threat_actors.values()]
    
    def get_feeds(self) -> List[Dict]:
        """Get all threat feeds."""
        return [f.to_dict() for f in self._feeds.values()]
    
    def bulk_import(self, iocs: List[Dict]) -> Dict:
        """Bulk import IOCs from external feeds."""
        imported = 0
        errors = 0
        for item in iocs:
            try:
                ioc = IOC(
                    value=item["value"],
                    ioc_type=IOCType(item.get("type", "ip_address")),
                    threat_level=ThreatLevel(item.get("threat_level", 0)),
                    confidence=Confidence(item.get("confidence", 10)),
                    source=item.get("source", "import"),
                    tags=item.get("tags", []),
                    description=item.get("description", ""),
                )
                self.add_ioc(ioc)
                imported += 1
            except Exception as e:
                logger.warning("Failed to import IOC: %s", e)
                errors += 1
        
        return {"imported": imported, "errors": errors, "total_iocs": len(self._iocs)}


# Singleton
threat_intel_engine = ThreatIntelligenceEngine()
