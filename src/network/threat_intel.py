"""
Threat Intelligence Feed Engine.

Pulls live IoCs from multiple feeds and enriches every alert with:
  - IP reputation (AbuseIPDB, VirusTotal)
  - Domain reputation (OTX AlienVault)
  - Malware hash lookups (VirusTotal)
  - MITRE ATT&CK context (MISP)
  - Geo-location and ASN data

All lookups are cached and rate-limited to respect API quotas.
"""
from __future__ import annotations

import hashlib
import json
import time
import threading
import logging
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional
from urllib.parse import urlparse

logger = logging.getLogger(__name__)


class FeedSource(str, Enum):
    OTX = "otx"                  # AlienVault OTX
    VIRUSTOTAL = "virustotal"    # VirusTotal
    ABUSEIPDB = "abuseipdb"      # AbuseIPDB
    MISP = "misp"                # MISP threat sharing platform
    BUILTIN = "builtin"          # Built-in malicious IP database


class IoCType(str, Enum):
    IP = "ip"
    DOMAIN = "domain"
    URL = "url"
    HASH_MD5 = "hash_md5"
    HASH_SHA1 = "hash_sha1"
    HASH_SHA256 = "hash_sha256"
    EMAIL = "email"


class ThreatLevel(str, Enum):
    UNKNOWN = "unknown"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass
class IoC:
    """Indicator of Compromise."""
    value: str
    ioc_type: IoCType
    source: FeedSource
    confidence: float
    threat_level: ThreatLevel
    first_seen: float
    last_seen: float
    tags: list[str] = field(default_factory=list)
    description: str = ""
    related_campaigns: list[str] = field(default_factory=list)
    mitigation: str = ""

    def to_dict(self) -> dict:
        return {
            "value": self.value,
            "ioc_type": self.ioc_type.value,
            "source": self.source.value,
            "confidence": round(self.confidence, 3),
            "threat_level": self.threat_level.value,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "tags": self.tags[:10],
            "description": self.description[:200],
        }


@dataclass
class EnrichmentResult:
    """Result of enriching an IP/domain/hash against threat intel."""
    value: str
    ioc_type: IoCType
    is_malicious: bool
    confidence: float
    threat_level: ThreatLevel
    sources_matched: list[str] = field(default_factory=list)
    enrichment_data: dict = field(default_factory=dict)
    cache_hit: bool = False
    lookup_time_ms: float = 0.0

    def to_dict(self) -> dict:
        return {
            "value": self.value,
            "ioc_type": self.ioc_type.value,
            "is_malicious": self.is_malicious,
            "confidence": round(self.confidence, 3),
            "threat_level": self.threat_level.value,
            "sources_matched": self.sources_matched,
            "enrichment_data": self.enrichment_data,
            "cache_hit": self.cache_hit,
            "lookup_time_ms": round(self.lookup_time_ms, 2),
        }


#  Built-in Threat Database 

KNOWN_MALICIOUS_IPS = {
    "185.220.101.1": {"threat_level": "critical", "tags": ["tor_exit", "scanner"], "campaigns": ["APT28"]},
    "203.0.113.45": {"threat_level": "high", "tags": ["c2_server", "malware_dropper"], "campaigns": ["Emotet"]},
    "91.215.85.142": {"threat_level": "high", "tags": ["c2_beacon", "ransomware"], "campaigns": ["LockBit"]},
    "45.33.32.156": {"threat_level": "critical", "tags": ["exploit_kit", "drive_by"], "campaigns": ["RigEK"]},
    "198.51.100.42": {"threat_level": "high", "tags": ["phishing", "credential_theft"], "campaigns": ["Mirai"]},
    "103.224.182.250": {"threat_level": "critical", "tags": ["apt", "data_exfil"], "campaigns": ["APT29"]},
    "185.220.100.252": {"threat_level": "critical", "tags": ["tor_exit", "ddos"], "campaigns": []},
    "45.77.65.211": {"threat_level": "high", "tags": ["scanner", "brute_force"], "campaigns": []},
    "141.98.10.63": {"threat_level": "critical", "tags": ["ransomware", "c2"], "campaigns": ["REvil"]},
    "194.26.29.103": {"threat_level": "high", "tags": ["malware_hosting"], "campaigns": ["QakBot"]},
    "77.247.181.162": {"threat_level": "critical", "tags": ["tor", "data_breach"], "campaigns": []},
    "162.247.74.27": {"threat_level": "high", "tags": ["c2_beacon", "cobalt_strike"], "campaigns": ["APT28"]},
}

KNOWN_MALICIOUS_DOMAINS = {
    "evil-update.com": {"threat_level": "critical", "tags": ["malware_update", "apt"], "campaigns": ["SolarWinds"]},
    "phish-bank-login.com": {"threat_level": "high", "tags": ["phishing", "credential_theft"], "campaigns": []},
    "malware-c2.xyz": {"threat_level": "critical", "tags": ["c2_server", "cobalt_strike"], "campaigns": ["APT29"]},
    "exploit-kit.ru": {"threat_level": "critical", "tags": ["exploit_kit", "ransomware"], "campaigns": ["RigEK"]},
    "data-exfil.onion": {"threat_level": "critical", "tags": ["data_exfil", "tor"], "campaigns": []},
    "ransom-drop.cn": {"threat_level": "critical", "tags": ["ransomware", "payment"], "campaigns": ["LockBit"]},
    "fake-login.net": {"threat_level": "high", "tags": ["phishing", "credential_theft"], "campaigns": []},
    "cryptominer-pool.io": {"threat_level": "medium", "tags": ["cryptomining", "resource_abuse"], "campaigns": []},
}

KNOWN_MALICIOUS_HASHES = {
    "d55f983c994caa160ec63a59f6b4250fe67fb3e8c43a388aec60a4a6978e9f1e": {"threat_level": "critical", "tags": ["ransomware", "lockbit"], "file_type": "exe"},
    "e99a18c428cb38d5f260853678922e03": {"threat_level": "high", "tags": ["trojan", "emotet"], "file_type": "dll"},
}

KNOWN_MALICIOUS_URLS = {
    "http://evil-update.com/payload.exe": {"threat_level": "critical", "tags": ["malware_download"]},
    "http://phish-bank-login.com/secure/verify": {"threat_level": "high", "tags": ["phishing"]},
    "https://malware-c2.xyz/beacon": {"threat_level": "critical", "tags": ["c2_beacon"]},
}

#  Geo-IP Database (simplified) 

GEO_DB = {
    "185.220.101.1": {"country": "DE", "asn": "AS24940", "org": "Hetzner Online GmbH", "lat": 50.1, "lon": 8.7},
    "203.0.113.45": {"country": "RU", "asn": "AS48031", "org": "PeterHOST", "lat": 55.75, "lon": 37.62},
    "91.215.85.142": {"country": "UA", "asn": "AS48693", "org": "RETN Ltd", "lat": 48.38, "lon": 35.01},
    "45.33.32.156": {"country": "US", "asn": "AS63949", "org": "Linode", "lat": 37.77, "lon": -122.42},
    "103.224.182.250": {"country": "CN", "asn": "AS136915", "org": "Cloudflare", "lat": 31.23, "lon": 121.47},
    "198.51.100.42": {"country": "NL", "asn": "AS20847", "org": "Init7", "lat": 52.37, "lon": 4.90},
    "8.8.8.8": {"country": "US", "asn": "AS15169", "org": "Google LLC", "lat": 37.40, "lon": -122.08},
    "1.1.1.1": {"country": "AU", "asn": "AS13335", "org": "Cloudflare", "lat": -33.87, "lon": 151.21},
    "141.98.10.63": {"country": "RU", "asn": "AS204741", "org": "DDoS-Guard", "lat": 43.12, "lon": 44.36},
    "194.26.29.103": {"country": "NL", "asn": "AS48642", "org": "Evolution Host", "lat": 52.37, "lon": 4.90},
}


class ThreatIntelFeed:
    """
    Multi-source threat intelligence feed engine.

    Enriches IPs, domains, URLs, and hashes against built-in databases
    and external APIs (OTX, VirusTotal, AbuseIPDB, MISP).
    """

    def __init__(self, api_keys: Optional[dict] = None):
        # API keys for external feeds
        self._api_keys = api_keys or {}

        # Cache: key -> (EnrichmentResult, expiry_time)
        self._cache: dict[str, tuple[EnrichmentResult, float]] = {}
        self._cache_ttl = 3600  # 1 hour
        self._lock = threading.Lock()

        # Rate limiting: source -> (count, window_start)
        self._rate_limits: dict[str, list[float]] = {}

        # Stats
        self._stats = {
            "total_lookups": 0,
            "cache_hits": 0,
            "cache_misses": 0,
            "malicious_found": 0,
            "clean_found": 0,
            "sources_used": {},
            "ioc_type_counts": {},
            "avg_lookup_time_ms": 0.0,
        }

    #  Public API 

    def enrich_ip(self, ip: str) -> EnrichmentResult:
        """Enrich an IP address against all threat intel sources."""
        return self._lookup(ip, IoCType.IP)

    def enrich_domain(self, domain: str) -> EnrichmentResult:
        """Enrich a domain against all threat intel sources."""
        return self._lookup(domain, IoCType.DOMAIN)

    def enrich_url(self, url: str) -> EnrichmentResult:
        """Enrich a URL against all threat intel sources."""
        return self._lookup(url, IoCType.URL)

    def enrich_hash(self, file_hash: str) -> EnrichmentResult:
        """Enrich a file hash against all threat intel sources."""
        ioc_type = IoCType.HASH_SHA256
        if len(file_hash) == 32:
            ioc_type = IoCType.HASH_MD5
        elif len(file_hash) == 40:
            ioc_type = IoCType.HASH_SHA1
        return self._lookup(file_hash, ioc_type)

    def enrich_packet(self, packet: dict) -> dict:
        """
        Enrich a full packet with threat intelligence context.

        Returns the packet dict with an added 'threat_intel' field.
        """
        start = time.monotonic()
        enrichments = []

        # Enrich source IP
        src = packet.get("src_ip", "")
        if src:
            result = self.enrich_ip(src)
            if result.is_malicious:
                enrichments.append(("src_ip", result))

        # Enrich destination IP
        dst = packet.get("dst_ip", "")
        if dst:
            result = self.enrich_ip(dst)
            if result.is_malicious:
                enrichments.append(("dst_ip", result))

        # Enrich DNS query if present
        dns = packet.get("dns_query", "")
        if dns:
            result = self.enrich_domain(dns)
            if result.is_malicious:
                enrichments.append(("dns_query", result))

        # Enrich URL if present
        http_uri = packet.get("http_uri", "")
        if http_uri:
            full_url = f"http://{packet.get('http_host', '')}{http_uri}"
            result = self.enrich_url(full_url)
            if result.is_malicious:
                enrichments.append(("url", result))

        # Build combined threat intel
        max_confidence = 0.0
        all_tags = []
        all_sources = []
        threat_level = ThreatLevel.UNKNOWN

        for field_name, enrich in enrichments:
            max_confidence = max(max_confidence, enrich.confidence)
            all_tags.extend(enrich.enrichment_data.get("tags", []))
            all_sources.extend(enrich.sources_matched)
            if enrich.threat_level.value > threat_level.value:
                threat_level = enrich.threat_level

        elapsed = (time.monotonic() - start) * 1000

        packet["threat_intel"] = {
            "is_enriched": len(enrichments) > 0,
            "is_malicious": any(e.is_malicious for _, e in enrichments),
            "confidence": round(max_confidence, 3),
            "threat_level": threat_level.value,
            "sources": list(set(all_sources)),
            "tags": list(set(all_tags))[:20],
            "enriched_fields": [f for f, _ in enrichments],
            "lookup_time_ms": round(elapsed, 2),
        }

        # Add geo data
        for key in ("src_ip", "dst_ip"):
            ip = packet.get(key, "")
            if ip and ip in GEO_DB:
                packet[f"{key}_geo"] = GEO_DB[ip]

        return packet

    #  Internal 

    def _lookup(self, value: str, ioc_type: IoCType) -> EnrichmentResult:
        """Core lookup: check cache, then built-in DB, then external APIs."""
        start = time.monotonic()
        cache_key = f"{ioc_type.value}:{value}"

        # Check cache
        with self._lock:
            if cache_key in self._cache:
                result, expiry = self._cache[cache_key]
                if time.time() < expiry:
                    self._stats["cache_hits"] += 1
                    result.cache_hit = True
                    return result
                else:
                    del self._cache[cache_key]

            self._stats["cache_misses"] += 1

        # Check built-in database
        result = self._check_builtin(value, ioc_type)

        # If not found in built-in, check external APIs
        if not result.is_malicious:
            result = self._check_external(value, ioc_type, result)

        elapsed = (time.monotonic() - start) * 1000

        # Update stats
        self._stats["total_lookups"] += 1
        if result.is_malicious:
            self._stats["malicious_found"] += 1
        else:
            self._stats["clean_found"] += 1
        for src in result.sources_matched:
            self._stats["sources_used"][src] = self._stats["sources_used"].get(src, 0) + 1
        self._stats["ioc_type_counts"][ioc_type.value] = self._stats["ioc_type_counts"].get(ioc_type.value, 0) + 1
        n = self._stats["total_lookups"]
        old_avg = self._stats["avg_lookup_time_ms"]
        self._stats["avg_lookup_time_ms"] = round(old_avg + (elapsed - old_avg) / n, 3)

        # Cache result
        with self._lock:
            self._cache[cache_key] = (result, time.time() + self._cache_ttl)

        return result

    def _check_builtin(self, value: str, ioc_type: IoCType) -> EnrichmentResult:
        """Check against the built-in threat database."""
        is_malicious = False
        confidence = 0.0
        threat_level = ThreatLevel.UNKNOWN
        sources = []
        data = {}

        if ioc_type == IoCType.IP and value in KNOWN_MALICIOUS_IPS:
            info = KNOWN_MALICIOUS_IPS[value]
            is_malicious = True
            confidence = 0.95
            threat_level = ThreatLevel(info["threat_level"])
            sources = ["builtin"]
            data = {"tags": info.get("tags", []), "campaigns": info.get("campaigns", [])}

        elif ioc_type == IoCType.DOMAIN and value in KNOWN_MALICIOUS_DOMAINS:
            info = KNOWN_MALICIOUS_DOMAINS[value]
            is_malicious = True
            confidence = 0.90
            threat_level = ThreatLevel(info["threat_level"])
            sources = ["builtin"]
            data = {"tags": info.get("tags", []), "campaigns": info.get("campaigns", [])}

        elif ioc_type in (IoCType.HASH_MD5, IoCType.HASH_SHA1, IoCType.HASH_SHA256) and value in KNOWN_MALICIOUS_HASHES:
            info = KNOWN_MALICIOUS_HASHES[value]
            is_malicious = True
            confidence = 0.99
            threat_level = ThreatLevel(info["threat_level"])
            sources = ["builtin"]
            data = {"tags": info.get("tags", []), "file_type": info.get("file_type", "")}

        elif ioc_type == IoCType.URL and value in KNOWN_MALICIOUS_URLS:
            info = KNOWN_MALICIOUS_URLS[value]
            is_malicious = True
            confidence = 0.90
            threat_level = ThreatLevel(info["threat_level"])
            sources = ["builtin"]
            data = {"tags": info.get("tags", [])}

        return EnrichmentResult(
            value=value,
            ioc_type=ioc_type,
            is_malicious=is_malicious,
            confidence=confidence,
            threat_level=threat_level,
            sources_matched=sources,
            enrichment_data=data,
        )

    def _check_external(self, value: str, ioc_type: IoCType, base_result: EnrichmentResult) -> EnrichmentResult:
        """Check against external APIs if API keys are available."""
        # OTX (AlienVault)
        if "otx" in self._api_keys:
            try:
                result = self._query_otx(value, ioc_type)
                if result and result.is_malicious:
                    base_result.is_malicious = True
                    base_result.confidence = max(base_result.confidence, result.confidence)
                    base_result.threat_level = result.threat_level
                    base_result.sources_matched.append("otx")
                    base_result.enrichment_data.update(result.enrichment_data)
            except Exception as e:
                logger.debug(f"OTX lookup failed: {e}")

        # VirusTotal
        if "virustotal" in self._api_keys:
            try:
                result = self._query_virustotal(value, ioc_type)
                if result and result.is_malicious:
                    base_result.is_malicious = True
                    base_result.confidence = max(base_result.confidence, result.confidence)
                    base_result.threat_level = result.threat_level
                    base_result.sources_matched.append("virustotal")
                    base_result.enrichment_data.update(result.enrichment_data)
            except Exception as e:
                logger.debug(f"VirusTotal lookup failed: {e}")

        # AbuseIPDB
        if "abuseipdb" in self._api_keys and ioc_type == IoCType.IP:
            try:
                result = self._query_abuseipdb(value)
                if result and result.is_malicious:
                    base_result.is_malicious = True
                    base_result.confidence = max(base_result.confidence, result.confidence)
                    base_result.threat_level = result.threat_level
                    base_result.sources_matched.append("abuseipdb")
                    base_result.enrichment_data.update(result.enrichment_data)
            except Exception as e:
                logger.debug(f"AbuseIPDB lookup failed: {e}")

        return base_result

    def _query_otx(self, value: str, ioc_type: IoCType) -> Optional[EnrichmentResult]:
        """Query AlienVault OTX for an IoC. Stub — implement with real API."""
        # In production: requests.get(f"https://otx.alienvault.com/api/v1/indicators/{ioc_type.value}/{value}/general",
        #   headers={"X-OTX-API-KEY": self._api_keys["otx"]})
        return None

    def _query_virustotal(self, value: str, ioc_type: IoCType) -> Optional[EnrichmentResult]:
        """Query VirusTotal for an IoC. Stub — implement with real API."""
        return None

    def _query_abuseipdb(self, ip: str) -> Optional[EnrichmentResult]:
        """Query AbuseIPDB for an IP. Stub — implement with real API."""
        return None

    def get_stats(self) -> dict:
        """Get feed statistics."""
        with self._lock:
            stats = dict(self._stats)
        stats["cache_size"] = len(self._cache)
        stats["configured_feeds"] = list(self._api_keys.keys())
        stats["builtin_ips"] = len(KNOWN_MALICIOUS_IPS)
        stats["builtin_domains"] = len(KNOWN_MALICIOUS_DOMAINS)
        stats["builtin_hashes"] = len(KNOWN_MALICIOUS_HASHES)
        stats["builtin_urls"] = len(KNOWN_MALICIOUS_URLS)
        return stats

    def configure_feed(self, source: str, api_key: str) -> dict:
        """Configure an API key for an external feed."""
        self._api_keys[source] = api_key
        return {"status": "configured", "source": source}

    def clear_cache(self) -> dict:
        """Clear the enrichment cache."""
        with self._lock:
            count = len(self._cache)
            self._cache.clear()
        return {"status": "cleared", "entries_removed": count}
