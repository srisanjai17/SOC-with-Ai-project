"""Real-time Threat Heatmap for network visualization.

Provides geographic and temporal mapping of threats across the network:
- IP geolocation from GeoIP database (synthetic in demo mode)
- Temporal heatmap (threats by hour of day / day of week)
- Protocol distribution heatmap
- Source/destination clustering
- Threat density mapping

Designed to power a Grafana-like real-time visualization panel.
"""

from __future__ import annotations

import math
import random
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Optional


# Synthetic GeoIP mapping for known ranges
GEOIP_DB = {
    "10.": {"country": "US", "city": "Internal", "lat": 38.9, "lon": -77.0, "org": "Corporate"},
    "172.": {"country": "US", "city": "Internal", "lat": 38.9, "lon": -77.0, "org": "Corporate"},
    "192.168.": {"country": "US", "city": "Internal", "lat": 38.9, "lon": -77.0, "org": "Corporate"},
    "185.220.": {"country": "DE", "city": "Berlin", "lat": 52.52, "lon": 13.405, "org": "Tor Exit Node"},
    "203.0.113.": {"country": "CN", "city": "Beijing", "lat": 39.904, "lon": 116.407, "org": "APT Group"},
    "198.51.100.": {"country": "RU", "city": "Moscow", "lat": 55.755, "lon": 37.617, "org": "Threat Actor"},
    "45.33.": {"country": "US", "city": "San Jose", "lat": 37.338, "lon": -121.886, "org": "VPS Provider"},
    "91.215.": {"country": "UA", "city": "Kyiv", "lat": 50.450, "lon": 30.523, "org": "Bulletproof Hosting"},
    "8.8.": {"country": "US", "city": "Mountain View", "lat": 37.405, "lon": -122.077, "org": "Google DNS"},
    "1.1.": {"country": "US", "city": "San Francisco", "lat": 37.774, "lon": -122.419, "org": "Cloudflare DNS"},
    "5.": {"country": "NL", "city": "Amsterdam", "lat": 52.367, "lon": 4.894, "org": "Hosting Provider"},
    "104.": {"country": "US", "city": "Various", "lat": 37.7, "lon": -122.4, "org": "Cloudflare"},
    "142.": {"country": "CA", "city": "Toronto", "lat": 43.653, "lon": -79.383, "org": "Cloud Provider"},
    "35.": {"country": "US", "city": "Boardman", "lat": 45.839, "lon": -119.701, "org": "AWS"},
}


def geolocate(ip: str) -> dict:
    """Get synthetic geolocation for an IP address."""
    for prefix, geo in GEOIP_DB.items():
        if ip.startswith(prefix):
            # Add some jitter so the same IP doesn't always map to exact same point
            jitter_lat = random.uniform(-0.5, 0.5)
            jitter_lon = random.uniform(-0.5, 0.5)
            return {
                **geo,
                "lat": round(geo["lat"] + jitter_lat, 4),
                "lon": round(geo["lon"] + jitter_lon, 4),
                "ip": ip,
            }
    # Unknown IP — random location
    return {
        "country": "??", "city": "Unknown",
        "lat": round(random.uniform(-60, 60), 4),
        "lon": round(random.uniform(-180, 180), 4),
        "org": "Unknown", "ip": ip,
    }


@dataclass
class HeatmapCell:
    """A single cell in the temporal heatmap."""
    hour: int
    day: int  # 0=Mon, 6=Sun
    threat_count: int = 0
    packet_count: int = 0
    avg_confidence: float = 0.0
    peak_confidence: float = 0.0
    top_threat: str = ""

    def to_dict(self) -> dict:
        return {
            "hour": self.hour,
            "day": self.day,
            "threat_count": self.threat_count,
            "packet_count": self.packet_count,
            "threat_rate": round(
                self.threat_count / max(self.packet_count, 1) * 100, 1
            ),
            "avg_confidence": round(self.avg_confidence, 3),
            "peak_confidence": round(self.peak_confidence, 3),
            "top_threat": self.top_threat,
            "density": min(1.0, self.threat_count / 10),  # Normalized 0-1
        }


class ThreatHeatmap:
    """Real-time network threat visualization engine."""

    MAX_POINTS = 50_000

    def __init__(self):
        self._points: deque[dict] = deque(maxlen=self.MAX_POINTS)
        self._temporal_grid: dict[tuple[int, int], HeatmapCell] = {}
        self._geo_cluster: dict[str, dict] = {}
        self._protocol_heat: defaultdict[int] = defaultdict(int)
        self._port_heat: defaultdict[int] = defaultdict(int)
        self._timeline: deque[dict] = deque(maxlen=5000)

        # Initialize temporal grid
        for day in range(7):
            for hour in range(24):
                self._temporal_grid[(hour, day)] = HeatmapCell(hour=hour, day=day)

    def record_event(self, event_dict: dict):
        """Record a network event for heatmap visualization."""
        ts = event_dict.get("timestamp", time.time())
        src_ip = event_dict.get("src_ip", "")
        dst_ip = event_dict.get("dst_ip", "")
        src_port = event_dict.get("src_port", 0)
        dst_port = event_dict.get("dst_port", 0)
        protocol = event_dict.get("protocol", "TCP")
        classification = event_dict.get("classification", "normal")
        confidence = event_dict.get("confidence", 0)
        is_suspicious = event_dict.get("is_suspicious", False)
        threat_type = event_dict.get("threat_type", "")

        # Geolocate source
        src_geo = geolocate(src_ip)
        dst_geo = geolocate(dst_ip)

        # Create map point
        point = {
            "src_lat": src_geo["lat"],
            "src_lon": src_geo["lon"],
            "src_country": src_geo["country"],
            "src_org": src_geo["org"],
            "dst_lat": dst_geo["lat"],
            "dst_lon": dst_geo["lon"],
            "dst_country": dst_geo["country"],
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "src_port": src_port,
            "dst_port": dst_port,
            "protocol": protocol,
            "classification": classification,
            "confidence": confidence,
            "is_suspicious": is_suspicious,
            "threat_type": threat_type,
            "timestamp": ts,
            "severity": self._classify_severity(classification, confidence),
        }

        self._points.append(point)

        # Update temporal heatmap
        local_time = time.gmtime(ts)
        day = local_time.tm_wday
        hour = local_time.tm_hour
        cell = self._temporal_grid[(hour, day)]
        cell.packet_count += 1
        if is_suspicious:
            cell.threat_count += 1
            n = cell.threat_count
            cell.avg_confidence = (
                (cell.avg_confidence * (n - 1) + confidence) / n
            )
            cell.peak_confidence = max(cell.peak_confidence, confidence)
            if threat_type:
                cell.top_threat = threat_type

        # Update geo cluster
        if is_suspicious:
            key = src_geo["country"]
            if key not in self._geo_cluster:
                self._geo_cluster[key] = {
                    "country": key,
                    "threat_count": 0,
                    "unique_ips": set(),
                    "avg_lat": src_geo["lat"],
                    "avg_lon": src_geo["lon"],
                    "orgs": set(),
                }
            cluster = self._geo_cluster[key]
            cluster["threat_count"] += 1
            cluster["unique_ips"].add(src_ip)
            cluster["orgs"].add(src_geo["org"])

        # Update protocol/port heat
        self._protocol_heat[protocol] += 1
        if is_suspicious:
            self._port_heat[dst_port] += 1

        # Timeline event (for live visualization)
        self._timeline.append({
            "timestamp": ts,
            "time_human": time.strftime("%H:%M:%S", time.gmtime(ts)),
            "src": f"{src_geo['country']}:{src_ip}",
            "dst": f"{dst_geo['country']}:{dst_ip}",
            "protocol": protocol,
            "classification": classification,
            "confidence": round(confidence, 3),
            "is_suspicious": is_suspicious,
            "severity": point["severity"],
        })

    def get_geo_points(self, limit: int = 500, suspicious_only: bool = False) -> list[dict]:
        """Get map points for geographic visualization."""
        points = list(self._points)
        if suspicious_only:
            points = [p for p in points if p["is_suspicious"]]
        return points[-limit:]

    def get_attack_lines(self, limit: int = 100) -> list[dict]:
        """Get attack connection lines for map visualization."""
        attacks = [p for p in list(self._points) if p["is_suspicious"]]
        lines = []
        for p in attacks[-limit:]:
            lines.append({
                "src_lat": p["src_lat"],
                "src_lon": p["src_lon"],
                "dst_lat": p["dst_lat"],
                "dst_lon": p["dst_lon"],
                "src_country": p["src_country"],
                "dst_country": p["dst_country"],
                "classification": p["classification"],
                "confidence": p["confidence"],
                "severity": p["severity"],
                "threat_type": p["threat_type"],
            })
        return lines

    def get_temporal_heatmap(self) -> list[dict]:
        """Get temporal heatmap grid (hour x day)."""
        grid = []
        for day in range(7):
            for hour in range(24):
                cell = self._temporal_grid[(hour, day)]
                grid.append(cell.to_dict())
        return grid

    def get_geo_clusters(self) -> list[dict]:
        """Get geographic threat clusters."""
        clusters = []
        for country, data in self._geo_cluster.items():
            clusters.append({
                "country": country,
                "threat_count": data["threat_count"],
                "unique_ips": len(data["unique_ips"]),
                "lat": data["avg_lat"],
                "lon": data["avg_lon"],
                "organizations": list(data["orgs"]),
            })
        return sorted(clusters, key=lambda c: c["threat_count"], reverse=True)

    def get_protocol_heat(self) -> dict:
        """Get protocol distribution heatmap data."""
        return dict(sorted(
            self._protocol_heat.items(), key=lambda x: x[1], reverse=True
        ))

    def get_port_heat(self, limit: int = 20) -> list[dict]:
        """Get suspicious port activity heatmap."""
        return sorted(
            [{"port": port, "threat_count": count}
             for port, count in self._port_heat.items()],
            key=lambda x: x["threat_count"], reverse=True,
        )[:limit]

    def get_timeline(self, limit: int = 100) -> list[dict]:
        """Get recent event timeline for live visualization."""
        return list(self._timeline)[-limit:]

    def get_summary(self) -> dict:
        """Get overall heatmap summary."""
        snapshot = list(self._points)
        total = len(snapshot)
        suspicious = sum(1 for p in snapshot if p["is_suspicious"])
        countries = set(p["src_country"] for p in snapshot if p["is_suspicious"])

        return {
            "total_events": total,
            "suspicious_events": suspicious,
            "threat_rate": round(suspicious / max(total, 1) * 100, 1),
            "unique_source_countries": len(countries),
            "top_countries": self.get_geo_clusters()[:5],
            "top_protocols": dict(list(self._protocol_heat.items())[:5]),
            "temporal_hotspots": [
                cell.to_dict() for cell in self._temporal_grid.values()
                if cell.threat_count > 0
            ],
        }

    def generate_demo_attacks(self, count: int = 30) -> int:
        """Generate diverse international demo attack data for the threat map.
        
        Creates realistic attack lines between multiple countries so the
        SVG threat map shows animated connections across the globe.
        Returns the number of attacks generated.
        """
        # Attacker countries with realistic lat/lon and threat types
        attackers = [
            {"cc": "RU", "city": "Moscow", "lat": 55.755, "lon": 37.617, "org": "Threat Actor", "threats": ["c2_beacon", "malware"]},
            {"cc": "CN", "city": "Beijing", "lat": 39.904, "lon": 116.407, "org": "APT Group", "threats": ["data_exfiltration", "suspicious_conn"]},
            {"cc": "KP", "city": "Pyongyang", "lat": 39.039, "lon": 125.762, "org": "State Actor", "threats": ["c2_beacon", "malware"]},
            {"cc": "IR", "city": "Tehran", "lat": 35.689, "lon": 51.389, "org": "APT33", "threats": ["phishing", "credential_theft"]},
            {"cc": "DE", "city": "Berlin", "lat": 52.52, "lon": 13.405, "org": "Tor Exit Node", "threats": ["c2_beacon"]},
            {"cc": "NL", "city": "Amsterdam", "lat": 52.367, "lon": 4.894, "org": "Bulletproof Host", "threats": ["malware", "c2_beacon"]},
            {"cc": "BR", "city": "Sao Paulo", "lat": -23.55, "lon": -46.63, "org": "Compromised VPS", "threats": ["suspicious_conn", "scanner"]},
            {"cc": "IN", "city": "Mumbai", "lat": 19.076, "lon": 72.878, "org": "Botnet Node", "threats": ["brute_force", "scanner"]},
            {"cc": "UA", "city": "Kyiv", "lat": 50.45, "lon": 30.523, "org": "Bulletproof Hosting", "threats": ["malware"]},
            {"cc": "VN", "city": "Ho Chi Minh", "lat": 10.823, "lon": 106.63, "org": "Proxy Network", "threats": ["suspicious_conn"]},
            {"cc": "NG", "city": "Lagos", "lat": 6.524, "lon": 3.379, "org": "Scam Network", "threats": ["phishing"]},
            {"cc": "ID", "city": "Jakarta", "lat": -6.208, "lon": 106.846, "org": "Compromised Server", "threats": ["data_exfiltration"]},
        ]
        
        # Target (internal network)
        target_lat = 38.9
        target_lon = -77.0
        
        threat_types = ["c2_beacon", "malware", "suspicious_conn", "data_exfiltration", "phishing", "scanner", "brute_force"]
        protocols = ["TCP", "UDP"]
        classifications = ["malware", "suspicious", "c2", "exfiltration", "phishing"]
        
        now = time.time()
        generated = 0
        
        for _ in range(count):
            attacker = random.choice(attackers)
            threat = random.choice(attacker["threats"])
            confidence = round(random.uniform(0.3, 0.95), 3)
            classification = random.choice(classifications)
            protocol = random.choice(protocols)
            src_port = random.choice([443, 8080, 4444, 5555, 80, 22, 3389, 6667])
            dst_port = random.choice([443, 80, 445, 3389, 8080, 53, 22])
            
            # Add jitter for visual variety
            src_lat = attacker["lat"] + random.uniform(-2, 2)
            src_lon = attacker["lon"] + random.uniform(-2, 2)
            
            # Random source IP from the country range
            src_ip = f"{random.randint(1,254)}.{random.randint(0,255)}.{random.randint(1,254)}.{random.randint(1,254)}"
            dst_ip = f"192.168.1.{random.randint(2,20)}"
            
            point = {
                "src_lat": round(src_lat, 4),
                "src_lon": round(src_lon, 4),
                "src_country": attacker["cc"],
                "src_org": attacker["org"],
                "dst_lat": target_lat + random.uniform(-1, 1),
                "dst_lon": target_lon + random.uniform(-1, 1),
                "dst_country": "US",
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "src_port": src_port,
                "dst_port": dst_port,
                "protocol": protocol,
                "classification": classification,
                "confidence": confidence,
                "is_suspicious": True,
                "threat_type": threat,
                "timestamp": now - random.uniform(0, 300),  # Spread over last 5 min
                "severity": self._classify_severity(classification, confidence),
            }
            self._points.append(point)
            
            # Update temporal grid
            local_time = time.gmtime(point["timestamp"])
            day = local_time.tm_wday
            hour = local_time.tm_hour
            cell = self._temporal_grid[(hour, day)]
            cell.packet_count += 1
            cell.threat_count += 1
            n = cell.threat_count
            cell.avg_confidence = (cell.avg_confidence * (n - 1) + confidence) / n
            cell.peak_confidence = max(cell.peak_confidence, confidence)
            cell.top_threat = threat
            
            # Update geo cluster
            key = attacker["cc"]
            if key not in self._geo_cluster:
                self._geo_cluster[key] = {
                    "country": key,
                    "threat_count": 0,
                    "unique_ips": set(),
                    "avg_lat": attacker["lat"],
                    "avg_lon": attacker["lon"],
                    "orgs": set(),
                }
            cluster = self._geo_cluster[key]
            cluster["threat_count"] += 1
            cluster["unique_ips"].add(src_ip)
            cluster["orgs"].add(attacker["org"])
            
            self._protocol_heat[protocol] += 1
            self._port_heat[dst_port] += 1
            
            self._timeline.append({
                "timestamp": point["timestamp"],
                "time_human": time.strftime("%H:%M:%S", time.gmtime(point["timestamp"])),
                "src": f"{attacker['cc']}:{src_ip}",
                "dst": f"US:{dst_ip}",
                "protocol": protocol,
                "classification": classification,
                "confidence": confidence,
                "is_suspicious": True,
                "severity": point["severity"],
            })
            generated += 1
        
        return generated

    @staticmethod
    def _classify_severity(classification: str, confidence: float) -> str:
        if classification in ("malware", "c2") and confidence >= 0.7:
            return "critical"
        elif classification in ("malware", "exfiltration", "phishing"):
            return "high"
        elif classification == "suspicious" and confidence >= 0.4:
            return "medium"
        elif classification == "suspicious":
            return "low"
        return "info"


# Singleton
threat_heatmap = ThreatHeatmap()
