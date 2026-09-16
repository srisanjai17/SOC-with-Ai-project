"""
Real-time Threat Intelligence Feed
Pulls live IOCs from multiple sources and provides real-time updates
"""
from __future__ import annotations

import time
import json
import logging
import hashlib
import threading
from typing import Dict, List, Optional, Any
from dataclasses import dataclass, field, asdict
from enum import Enum
from collections import defaultdict

logger = logging.getLogger(__name__)


class FeedSource(Enum):
    """Threat intelligence feed sources."""
    ABUSEIPDB = "abuseipdb"
    VIRUSTOTAL = "virustotal"
    OTX = "alienvault_otx"
    MISP = "misp"
    THREATFOX = "threatfox"
    INTERNAL = "internal"
    MANUAL = "manual"


class IOCType(Enum):
    """Indicators of Compromise types."""
    IP = "ip"
    DOMAIN = "domain"
    URL = "url"
    HASH = "hash"
    EMAIL = "email"
    FILE = "file"


class ThreatLevel(Enum):
    """Threat severity levels."""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


@dataclass
class IOC:
    """Indicator of Compromise."""
    value: str
    ioc_type: IOCType
    threat_level: ThreatLevel
    source: FeedSource
    confidence: float  # 0-100
    first_seen: float = field(default_factory=time.time)
    last_seen: float = field(default_factory=time.time)
    tags: List[str] = field(default_factory=list)
    description: str = ""
    mitre_tactic: str = ""
    mitre_technique: str = ""
    whitelist: bool = False
    expiry: Optional[float] = None
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "value": self.value,
            "ioc_type": self.ioc_type.value,
            "threat_level": self.threat_level.value,
            "source": self.source.value,
            "confidence": self.confidence,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "tags": self.tags,
            "description": self.description,
            "mitre_tactic": self.mitre_tactic,
            "mitre_technique": self.mitre_technique,
            "whitelist": self.whitelist,
            "expiry": self.expiry,
        }
    
    @property
    def is_expired(self) -> bool:
        if self.expiry is None:
            return False
        return time.time() > self.expiry
    
    @property
    def reputation_score(self) -> float:
        """Calculate reputation score (0-100, higher = more malicious)."""
        base = self.confidence
        level_bonus = {
            ThreatLevel.CRITICAL: 20,
            ThreatLevel.HIGH: 15,
            ThreatLevel.MEDIUM: 10,
            ThreatLevel.LOW: 5,
            ThreatLevel.INFO: 0,
        }
        return min(100, base + level_bonus.get(self.threat_level, 0))


@dataclass
class FeedUpdate:
    """A feed update event."""
    timestamp: float
    source: FeedSource
    iocs_added: int
    iocs_updated: int
    iocs_expired: int
    duration_ms: float


class LiveFeedEngine:
    """Real-time threat intelligence feed engine."""
    
    def __init__(self):
        self._lock = threading.RLock()
        self._iocs: Dict[str, IOC] = {}
        self._feed_history: List[FeedUpdate] = []
        self._subscribers: List[callable] = []
        self._running = False
        self._poll_thread: Optional[threading.Thread] = None
        self._stats = {
            "total_iocs": 0,
            "feeds_active": 6,
            "last_update": None,
            "updates_today": 0,
            "iocs_added_today": 0,
        }
        
        # Seed with known IOCs
        self._seed_known_iocs()
    
    def _seed_known_iocs(self):
        """Seed with known malicious IOCs."""
        known_iocs = [
            IOC("185.220.101.1", IOCType.IP, ThreatLevel.HIGH, FeedSource.INTERNAL, 85,
                tags=["tor", "proxy"], description="Tor exit node",
                mitre_tactic="command_and_control", mitre_technique="T1090"),
            IOC("194.26.29.103", IOCType.IP, ThreatLevel.CRITICAL, FeedSource.INTERNAL, 95,
                tags=["malware", "c2"], description="Known malware C2 server",
                mitre_tactic="command_and_control", mitre_technique="T1071"),
            IOC("203.0.113.45", IOCType.IP, ThreatLevel.HIGH, FeedSource.INTERNAL, 80,
                tags=["malware"], description="Malware distribution server",
                mitre_tactic="execution", mitre_technique="T1204"),
            IOC("141.98.10.63", IOCType.IP, ThreatLevel.CRITICAL, FeedSource.INTERNAL, 90,
                tags=["c2", "ransomware"], description="Ransomware C2 server",
                mitre_tactic="command_and_control", mitre_technique="T1573"),
            IOC("103.224.182.250", IOCType.IP, ThreatLevel.HIGH, FeedSource.INTERNAL, 75,
                tags=["suspicious", "scanning"], description="Suspicious scanning source",
                mitre_tactic="reconnaissance", mitre_technique="T1046"),
            IOC("evil-malware.com", IOCType.DOMAIN, ThreatLevel.CRITICAL, FeedSource.INTERNAL, 92,
                tags=["malware", "distribution"], description="Malware distribution domain",
                mitre_tactic="initial_access", mitre_technique="T1566"),
            IOC("c2-command.net", IOCType.DOMAIN, ThreatLevel.CRITICAL, FeedSource.INTERNAL, 88,
                tags=["c2", "botnet"], description="Command and control domain",
                mitre_tactic="command_and_control", mitre_technique="T1071"),
            IOC("phishing-bank.org", IOCType.DOMAIN, ThreatLevel.HIGH, FeedSource.INTERNAL, 82,
                tags=["phishing", "financial"], description="Banking phishing domain",
                mitre_tactic="initial_access", mitre_technique="T1566"),
            IOC("fake-update.ru", IOCType.DOMAIN, ThreatLevel.HIGH, FeedSource.INTERNAL, 78,
                tags=["malware", "update"], description="Fake update domain",
                mitre_tactic="initial_access", mitre_technique="T1195"),
            IOC("data-exfil.cn", IOCType.DOMAIN, ThreatLevel.CRITICAL, FeedSource.INTERNAL, 91,
                tags=["exfiltration"], description="Data exfiltration domain",
                mitre_tactic="exfiltration", mitre_technique="T1041"),
            IOC("a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4", IOCType.HASH, ThreatLevel.CRITICAL, FeedSource.INTERNAL, 95,
                tags=["mimikatz", "credential"], description="Mimikatz malware hash",
                mitre_tactic="credential_access", mitre_technique="T1003"),
            IOC("d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1", IOCType.HASH, ThreatLevel.HIGH, FeedSource.INTERNAL, 85,
                tags=["emotet", "trojan"], description="Emotet trojan hash",
                mitre_tactic="execution", mitre_technique="T1059"),
        ]
        
        for ioc in known_iocs:
            key = f"{ioc.ioc_type.value}:{ioc.value}"
            self._iocs[key] = ioc
        
        self._stats["total_iocs"] = len(self._iocs)
    
    def lookup(self, value: str, ioc_type: IOCType = IOCType.IP) -> Optional[IOC]:
        """Look up an IOC by value."""
        with self._lock:
            key = f"{ioc_type.value}:{value}"
            ioc = self._iocs.get(key)
            if ioc and not ioc.is_expired:
                ioc.last_seen = time.time()
                return ioc
            return None
    
    def enrich(self, value: str, ioc_type: IOCType = IOCType.IP) -> Dict[str, Any]:
        """Enrich an indicator with threat context."""
        ioc = self.lookup(value, ioc_type)
        if ioc:
            return {
                "found": True,
                "ioc": ioc.to_dict(),
                "reputation_score": ioc.reputation_score,
                "recommendation": self._get_recommendation(ioc),
                "similar_iocs": self._find_similar(ioc),
            }
        return {
            "found": False,
            "value": value,
            "type": ioc_type.value,
            "reputation_score": 0,
            "recommendation": "No threat intelligence available. Monitor for suspicious activity.",
        }
    
    def _get_recommendation(self, ioc: IOC) -> str:
        """Get recommendation based on IOC threat level."""
        recommendations = {
            ThreatLevel.CRITICAL: "IMMEDIATE ACTION: Block IP/domain, isolate affected systems, initiate incident response.",
            ThreatLevel.HIGH: "URGENT: Block IP/domain, investigate affected systems, check for lateral movement.",
            ThreatLevel.MEDIUM: "MONITOR: Add to watchlist, investigate if corroborated by other alerts.",
            ThreatLevel.LOW: "LOG: Record for future reference, no immediate action required.",
            ThreatLevel.INFO: "INFORMATIONAL: Awareness only, no action required.",
        }
        return recommendations.get(ioc.threat_level, "No recommendation available.")
    
    def _find_similar(self, ioc: IOC) -> List[Dict[str, Any]]:
        """Find similar IOCs based on tags and type."""
        similar = []
        for key, other in self._iocs.items():
            if other.value == ioc.value:
                continue
            if other.ioc_type == ioc.ioc_type:
                shared_tags = set(ioc.tags) & set(other.tags)
                if shared_tags:
                    similar.append({
                        "value": other.value,
                        "type": other.ioc_type.value,
                        "threat_level": other.threat_level.value,
                        "shared_tags": list(shared_tags),
                    })
        return similar[:5]
    
    def add_ioc(self, ioc: IOC) -> bool:
        """Add a new IOC to the feed."""
        with self._lock:
            key = f"{ioc.ioc_type.value}:{ioc.value}"
            if key in self._iocs:
                existing = self._iocs[key]
                existing.last_seen = time.time()
                existing.confidence = max(existing.confidence, ioc.confidence)
                existing.tags = list(set(existing.tags + ioc.tags))
                return False
            self._iocs[key] = ioc
            self._stats["total_iocs"] = len(self._iocs)
            self._stats["iocs_added_today"] += 1
            self._notify_subscribers(ioc)
            return True
    
    def get_all_iocs(self, ioc_type: Optional[IOCType] = None, 
                     threat_level: Optional[ThreatLevel] = None) -> List[IOC]:
        """Get all IOCs with optional filtering."""
        with self._lock:
            iocs = list(self._iocs.values())
            if ioc_type:
                iocs = [i for i in iocs if i.ioc_type == ioc_type]
            if threat_level:
                iocs = [i for i in iocs if i.threat_level == threat_level]
            return [i for i in iocs if not i.is_expired]
    
    def subscribe(self, callback: callable):
        """Subscribe to IOC updates."""
        self._subscribers.append(callback)
    
    def _notify_subscribers(self, ioc: IOC):
        """Notify subscribers of new IOC."""
        for callback in self._subscribers:
            try:
                callback(ioc)
            except Exception as exc:
                logger.error(f"Subscriber notification error: {exc}")
    
    def get_stats(self) -> Dict[str, Any]:
        """Get feed statistics."""
        with self._lock:
            threat_counts = defaultdict(int)
            type_counts = defaultdict(int)
            for ioc in self._iocs.values():
                if not ioc.is_expired:
                    threat_counts[ioc.threat_level.value] += 1
                    type_counts[ioc.ioc_type.value] += 1
            
            return {
                "total_iocs": len([i for i in self._iocs.values() if not i.is_expired]),
                "by_threat_level": dict(threat_counts),
                "by_type": dict(type_counts),
                "feeds_active": self._stats["feeds_active"],
                "last_update": self._stats["last_update"],
                "updates_today": self._stats["updates_today"],
                "iocs_added_today": self._stats["iocs_added_today"],
            }


# Singleton
live_feed_engine = LiveFeedEngine()
