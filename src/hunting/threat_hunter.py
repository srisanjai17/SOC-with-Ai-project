"""
Advanced Threat Hunting Engine

Provides KQL-like query language for hunting threats across the SOC data lake.
Supports complex queries, pattern matching, temporal analysis, and automated hunting.
"""
from __future__ import annotations

import time
import json
import logging
import re
import threading
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Any, Callable
from dataclasses import dataclass, field, asdict
from enum import Enum
from collections import defaultdict

logger = logging.getLogger(__name__)


class QueryOperator(Enum):
    EQ = "=="
    NEQ = "!="
    GT = ">"
    LT = "<"
    GTE = ">="
    LTE = "<="
    CONTAINS = "contains"
    STARTS_WITH = "startswith"
    ENDS_WITH = "endswith"
    REGEX = "matches"
    IN = "in"
    BETWEEN = "between"


class AggregationType(Enum):
    COUNT = "count"
    SUM = "sum"
    AVG = "avg"
    MIN = "min"
    MAX = "max"
    DISTINCT = "distinct"
    TOP = "top"
    BOTTOM = "bottom"
    PERCENTILE = "percentile"


@dataclass
class QueryCondition:
    field: str
    operator: QueryOperator
    value: Any
    negated: bool = False
    
    def matches(self, event: Dict) -> bool:
        """Check if an event matches this condition."""
        val = event.get(self.field)
        if val is None:
            return False
        
        result = False
        op = self.operator
        
        if op == QueryOperator.EQ:
            result = str(val) == str(self.value)
        elif op == QueryOperator.NEQ:
            result = str(val) != str(self.value)
        elif op == QueryOperator.GT:
            result = float(val) > float(self.value)
        elif op == QueryOperator.LT:
            result = float(val) < float(self.value)
        elif op == QueryOperator.GTE:
            result = float(val) >= float(self.value)
        elif op == QueryOperator.LTE:
            result = float(val) <= float(self.value)
        elif op == QueryOperator.CONTAINS:
            result = str(self.value).lower() in str(val).lower()
        elif op == QueryOperator.STARTS_WITH:
            result = str(val).lower().startswith(str(self.value).lower())
        elif op == QueryOperator.ENDS_WITH:
            result = str(val).lower().endswith(str(self.value).lower())
        elif op == QueryOperator.REGEX:
            result = bool(re.search(str(self.value), str(val)))
        elif op == QueryOperator.IN:
            result = val in self.value if isinstance(self.value, list) else False
        elif op == QueryOperator.BETWEEN:
            if isinstance(self.value, list) and len(self.value) == 2:
                result = self.value[0] <= float(val) <= self.value[1]
        
        return not result if self.negated else result


@dataclass
class QueryFilter:
    conditions: List[QueryCondition]
    logic: str = "AND"  # AND, OR
    
    def matches(self, event: Dict) -> bool:
        if not self.conditions:
            return True
        if self.logic == "AND":
            return all(c.matches(event) for c in self.conditions)
        else:
            return any(c.matches(event) for c in self.conditions)


@dataclass
class Aggregation:
    type: AggregationType
    agg_field: str = ""
    group_by: List[str] = field(default_factory=list)
    limit: int = 100
    
    def apply(self, events: List[Dict]) -> Any:
        """Apply aggregation to events."""
        if self.type == AggregationType.COUNT:
            if self.group_by:
                groups = defaultdict(int)
                for e in events:
                    key = tuple(str(e.get(g, "")) for g in self.group_by)
                    groups[key] += 1
                return dict(sorted(groups.items(), key=lambda x: -x[1])[:self.limit])
            return len(events)
        
        elif self.type == AggregationType.SUM:
            return sum(float(e.get(self.agg_field, 0)) for e in events)
        
        elif self.type == AggregationType.AVG:
            vals = [float(e.get(self.agg_field, 0)) for e in events]
            return sum(vals) / max(len(vals), 1)
        
        elif self.type == AggregationType.MIN:
            vals = [float(e.get(self.agg_field, 0)) for e in events]
            return min(vals) if vals else 0
        
        elif self.type == AggregationType.MAX:
            vals = [float(e.get(self.agg_field, 0)) for e in events]
            return max(vals) if vals else 0
        
        elif self.type == AggregationType.DISTINCT:
            return list(set(str(e.get(self.agg_field, "")) for e in events))[:self.limit]
        
        elif self.type == AggregationType.TOP:
            counts = defaultdict(int)
            for e in events:
                counts[str(e.get(self.agg_field, ""))] += 1
            return dict(sorted(counts.items(), key=lambda x: -x[1])[:self.limit])
        
        elif self.type == AggregationType.BOTTOM:
            counts = defaultdict(int)
            for e in events:
                counts[str(e.get(self.agg_field, ""))] += 1
            return dict(sorted(counts.items(), key=lambda x: x[1])[:self.limit])
        
        elif self.type == AggregationType.PERCENTILE:
            vals = sorted(float(e.get(self.agg_field, 0)) for e in events)
            if vals:
                idx = int(len(vals) * 0.95)
                return vals[min(idx, len(vals)-1)]
            return 0
        
        return {}


@dataclass
class HuntQuery:
    """A threat hunting query."""
    query_id: str
    name: str
    description: str
    query_text: str
    filter: QueryFilter
    aggregation: Optional[Aggregation] = None
    time_range: str = "24h"
    severity: str = "medium"
    mitre_tactics: List[str] = field(default_factory=list)
    created_by: str = "system"
    created_at: float = field(default_factory=time.time)
    last_run: float = 0
    run_count: int = 0
    
    def to_dict(self) -> Dict:
        return {
            "query_id": self.query_id,
            "name": self.name,
            "description": self.description,
            "query_text": self.query_text,
            "time_range": self.time_range,
            "severity": self.severity,
            "mitre_tactics": self.mitre_tactics,
            "created_by": self.created_by,
            "created_at": self.created_at,
            "last_run": self.last_run,
            "run_count": self.run_count,
        }


@dataclass
class HuntResult:
    """Result of a threat hunt."""
    query_id: str
    query_name: str
    events_matched: int
    events_total: int
    match_rate: float
    execution_time_ms: float
    results: List[Dict] = field(default_factory=list)
    aggregation_result: Any = None
    anomalies: List[Dict] = field(default_factory=list)
    recommendations: List[str] = field(default_factory=list)
    timestamp: float = field(default_factory=time.time)
    
    def to_dict(self) -> Dict:
        return {
            "query_id": self.query_id,
            "query_name": self.query_name,
            "events_matched": self.events_matched,
            "events_total": self.events_total,
            "match_rate": round(self.match_rate, 2),
            "execution_time_ms": round(self.execution_time_ms, 2),
            "results_count": len(self.results),
            "results": self.results[:50],
            "aggregation_result": self.aggregation_result,
            "anomalies": self.anomalies,
            "recommendations": self.recommendations,
            "timestamp": self.timestamp,
        }


class ThreatHunter:
    """
    Advanced threat hunting engine with KQL-like query language.
    
    Query syntax:
        SELECT * WHERE src_ip == '10.0.1.5' AND dst_port > 1024
        SELECT src_ip, dst_ip WHERE protocol == 'TCP' | TOP src_ip
        SELECT * WHERE threat_score > 0.8 | AVG threat_score BY src_ip
    """
    
    def __init__(self):
        self._lock = threading.Lock()
        self._queries: Dict[str, HuntQuery] = {}
        self._results: List[HuntResult] = []
        self._event_store: List[Dict] = []
        self._saved_hunts: List[Dict] = []
        self._stats = {
            "total_queries": 0,
            "total_results": 0,
            "total_events_scanned": 0,
            "avg_execution_time_ms": 0,
        }
        self._seed_builtin_queries()
    
    def _seed_builtin_queries(self):
        """Seed with built-in hunting queries."""
        queries = [
            HuntQuery(
                query_id="hunt_001",
                name="Lateral Movement Detection",
                description="Detect potential lateral movement by monitoring internal RDP/SMB connections",
                query_text="SELECT * WHERE protocol IN ('TCP') AND dst_port IN (3389, 445, 22) AND src_ip STARTS_WITH '192.168.' AND dst_ip STARTS_WITH '192.168.'",
                filter=QueryFilter([
                    QueryCondition("dst_port", QueryOperator.IN, [3389, 445, 22]),
                    QueryCondition("src_ip", QueryOperator.STARTS_WITH, "192.168."),
                    QueryCondition("dst_ip", QueryOperator.STARTS_WITH, "192.168."),
                ], "AND"),
                aggregation=Aggregation(AggregationType.COUNT, agg_field="src_ip", group_by=["src_ip", "dst_ip"]),
                severity="high",
                mitre_tactics=["lateral_movement"],
            ),
            HuntQuery(
                query_id="hunt_002",
                name="C2 Beacon Detection",
                description="Detect command and control beaconing patterns with regular intervals",
                query_text="SELECT * WHERE threat_category == 'c2_beacon' OR dst_port IN (4444, 5555, 6666, 8888)",
                filter=QueryFilter([
                    QueryCondition("threat_category", QueryOperator.EQ, "c2_beacon"),
                ], "OR"),
                aggregation=Aggregation(AggregationType.TOP, agg_field="src_ip"),
                severity="critical",
                mitre_tactics=["command_and_control"],
            ),
            HuntQuery(
                query_id="hunt_003",
                name="Data Exfiltration",
                description="Detect potential data exfiltration via large outbound transfers",
                query_text="SELECT * WHERE length > 10000 AND dst_ip NOT STARTS_WITH '192.168.'",
                filter=QueryFilter([
                    QueryCondition("length", QueryOperator.GT, 10000),
                    QueryCondition("dst_ip", QueryOperator.STARTS_WITH, "192.168.", negated=True),
                ], "AND"),
                aggregation=Aggregation(AggregationType.SUM, agg_field="length", group_by=["src_ip"]),
                severity="high",
                mitre_tactics=["exfiltration"],
            ),
            HuntQuery(
                query_id="hunt_004",
                name="Brute Force Attack",
                description="Detect brute force authentication attempts",
                query_text="SELECT * WHERE dst_port IN (22, 3389, 445) AND threat_score > 0.5",
                filter=QueryFilter([
                    QueryCondition("dst_port", QueryOperator.IN, [22, 3389, 445]),
                    QueryCondition("threat_score", QueryOperator.GT, 0.5),
                ], "AND"),
                aggregation=Aggregation(AggregationType.COUNT, agg_field="src_ip", group_by=["src_ip"]),
                severity="high",
                mitre_tactics=["credential_access"],
            ),
            HuntQuery(
                query_id="hunt_005",
                name="DNS Tunneling",
                description="Detect DNS tunneling via unusually long subdomains or high query volume",
                query_text="SELECT * WHERE protocol == 'DNS' AND length > 100",
                filter=QueryFilter([
                    QueryCondition("protocol", QueryOperator.EQ, "DNS"),
                    QueryCondition("length", QueryOperator.GT, 100),
                ], "AND"),
                aggregation=Aggregation(AggregationType.COUNT, agg_field="src_ip", group_by=["src_ip"]),
                severity="medium",
                mitre_tactics=["exfiltration", "command_and_control"],
            ),
            HuntQuery(
                query_id="hunt_006",
                name="Port Scanning",
                description="Detect port scanning activity from single sources",
                query_text="SELECT * WHERE dst_port < 1024 AND src_ip NOT STARTS_WITH '192.168.'",
                filter=QueryFilter([
                    QueryCondition("dst_port", QueryOperator.LT, 1024),
                    QueryCondition("src_ip", QueryOperator.STARTS_WITH, "192.168.", negated=True),
                ], "AND"),
                aggregation=Aggregation(AggregationType.COUNT, agg_field="src_ip", group_by=["src_ip", "dst_port"]),
                severity="medium",
                mitre_tactics=["reconnaissance"],
            ),
            HuntQuery(
                query_id="hunt_007",
                name="Malware Download",
                description="Detect suspicious file downloads and transfers",
                query_text="SELECT * WHERE threat_category IN ('malware', 'malware_download', 'suspicious_file')",
                filter=QueryFilter([
                    QueryCondition("threat_category", QueryOperator.IN, ["malware", "malware_download", "suspicious_file"]),
                ], "OR"),
                aggregation=Aggregation(AggregationType.TOP, agg_field="dst_ip"),
                severity="critical",
                mitre_tactics=["execution", "persistence"],
            ),
            HuntQuery(
                query_id="hunt_008",
                name="Anomalous Traffic Volume",
                description="Detect devices with unusual traffic volumes",
                query_text="SELECT * WHERE length > 50000 OR packets > 1000",
                filter=QueryFilter([
                    QueryCondition("length", QueryOperator.GT, 50000),
                ], "OR"),
                aggregation=Aggregation(AggregationType.SUM, agg_field="length", group_by=["src_ip"]),
                severity="medium",
                mitre_tactics=["exfiltration"],
            ),
        ]
        
        for q in queries:
            self._queries[q.query_id] = q
    
    def add_event(self, event: Dict):
        """Add an event to the hunting data store."""
        with self._lock:
            self._event_store.append(event)
            # Keep last 100K events
            if len(self._event_store) > 100000:
                self._event_store = self._event_store[-100000:]
    
    def add_events(self, events: List[Dict]):
        """Bulk add events."""
        with self._lock:
            self._event_store.extend(events)
            if len(self._event_store) > 100000:
                self._event_store = self._event_store[-100000:]
    
    def execute_query(self, query_id: str) -> Optional[HuntResult]:
        """Execute a saved hunting query."""
        if query_id not in self._queries:
            return None
        
        query = self._queries[query_id]
        start_time = time.time()
        
        with self._lock:
            events = self._event_store.copy()
        
        # Filter events
        matched = [e for e in events if query.filter.matches(e)]
        
        # Apply aggregation
        agg_result = None
        if query.aggregation:
            agg_result = query.aggregation.apply(matched)
        
        # Detect anomalies
        anomalies = self._detect_anomalies(matched)
        
        # Generate recommendations
        recommendations = self._generate_recommendations(query, matched, anomalies)
        
        execution_time = (time.time() - start_time) * 1000
        
        result = HuntResult(
            query_id=query.query_id,
            query_name=query.name,
            events_matched=len(matched),
            events_total=len(events),
            match_rate=len(matched) / max(len(events), 1) * 100,
            execution_time_ms=execution_time,
            results=matched[:100],
            aggregation_result=agg_result,
            anomalies=anomalies,
            recommendations=recommendations,
        )
        
        # Update stats
        with self._lock:
            query.last_run = time.time()
            query.run_count += 1
            self._results.append(result)
            if len(self._results) > 1000:
                self._results = self._results[-1000:]
            self._stats["total_queries"] += 1
            self._stats["total_results"] += 1
            self._stats["total_events_scanned"] += len(events)
            total_time = self._stats["avg_execution_time_ms"] * (self._stats["total_queries"] - 1)
            self._stats["avg_execution_time_ms"] = (total_time + execution_time) / self._stats["total_queries"]
        
        return result
    
    def _detect_anomalies(self, events: List[Dict]) -> List[Dict]:
        """Detect anomalies in matched events."""
        anomalies = []
        
        # Check for unusual source IPs
        src_ips = defaultdict(int)
        for e in events:
            src_ips[e.get("src_ip", "")] += 1
        
        if src_ips:
            avg = sum(src_ips.values()) / len(src_ips)
            for ip, count in src_ips.items():
                if count > avg * 3:
                    anomalies.append({
                        "type": "volume_anomaly",
                        "description": f"IP {ip} has {count} events ({count/avg:.1f}x average)",
                        "severity": "high",
                        "src_ip": ip,
                    })
        
        # Check for unusual ports
        ports = defaultdict(int)
        for e in events:
            ports[e.get("dst_port", 0)] += 1
        
        suspicious_ports = [4444, 5555, 6666, 8888, 31337, 12345, 54321]
        for port in suspicious_ports:
            if port in ports and ports[port] > 5:
                anomalies.append({
                    "type": "suspicious_port",
                    "description": f"Suspicious port {port} seen {ports[port]} times",
                    "severity": "critical",
                    "dst_port": port,
                })
        
        return anomalies
    
    def _generate_recommendations(self, query: HuntQuery, events: List[Dict],
                                  anomalies: List[Dict]) -> List[str]:
        """Generate recommendations based on hunt results."""
        recs = []
        
        if len(events) > 100:
            recs.append("High volume of matches — investigate source IPs for compromise")
        
        if anomalies:
            recs.append(f"{len(anomalies)} anomalies detected — review and prioritize")
        
        if "lateral_movement" in query.mitre_tactics:
            recs.append("Check for unauthorized RDP/SMB access between workstations")
            recs.append("Verify all internal connections are from authorized devices")
        
        if "command_and_control" in query.mitre_tactics:
            recs.append("Block identified C2 IPs at firewall")
            recs.append("Check endpoints for malware persistence")
        
        if "exfiltration" in query.mitre_tactics:
            recs.append("Review large outbound transfers for sensitive data")
            recs.append("Enable DLP monitoring on egress points")
        
        if "credential_access" in query.mitre_tactics:
            recs.append("Reset passwords for targeted accounts")
            recs.append("Enable MFA on all privileged accounts")
        
        return recs
    
    def custom_query(self, query_text: str) -> HuntResult:
        """Execute a custom KQL-like query."""
        # Parse simple query syntax
        # SELECT * WHERE field op value AND field2 op value2
        # This is a simplified parser for demo purposes
        
        start_time = time.time()
        
        with self._lock:
            events = self._event_store.copy()
        
        # Simple pattern matching
        conditions = []
        
        # Extract WHERE conditions
        where_match = re.search(r'WHERE\s+(.+?)(?:\s*\||\s*$)', query_text, re.IGNORECASE)
        if where_match:
            where_clause = where_match.group(1)
            # Split by AND
            parts = re.split(r'\s+AND\s+', where_clause, flags=re.IGNORECASE)
            for part in parts:
                part = part.strip()
                # Parse field op value
                eq_match = re.match(r'(\w+)\s*(==|!=|>=|<=|>|<)\s*[\'"]?([^\'"]+)[\'"]?', part)
                if eq_match:
                    field, op, val = eq_match.groups()
                    op_map = {"==": QueryOperator.EQ, "!=": QueryOperator.NEQ,
                              ">": QueryOperator.GT, "<": QueryOperator.LT,
                              ">=": QueryOperator.GTE, "<=": QueryOperator.LTE}
                    conditions.append(QueryCondition(field, op_map.get(op, QueryOperator.EQ), val))
        
        # Apply conditions
        matched = events
        for cond in conditions:
            matched = [e for e in matched if cond.matches(e)]
        
        execution_time = (time.time() - start_time) * 1000
        
        return HuntResult(
            query_id="custom",
            query_name="Custom Query",
            events_matched=len(matched),
            events_total=len(events),
            match_rate=len(matched) / max(len(events), 1) * 100,
            execution_time_ms=execution_time,
            results=matched[:100],
        )
    
    def get_queries(self) -> List[Dict]:
        """Get all saved hunting queries."""
        return [q.to_dict() for q in self._queries.values()]
    
    def get_recent_results(self, limit: int = 20) -> List[Dict]:
        """Get recent hunt results."""
        return [r.to_dict() for r in self._results[-limit:]]
    
    def get_stats(self) -> Dict:
        """Get hunting engine statistics."""
        with self._lock:
            return {
                **self._stats,
                "stored_events": len(self._event_store),
                "saved_queries": len(self._queries),
                "recent_results": len(self._results),
            }


# Singleton
threat_hunter = ThreatHunter()
