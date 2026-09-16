"""Threat Hunting Query Language — SQL-like syntax for searching alerts.

Provides a mini query language for threat hunters:

  SELECT * FROM alerts WHERE severity = 'critical' AND source_ip LIKE '185%'
  SELECT source_ip, COUNT(*) as cnt FROM alerts GROUP BY source_ip ORDER BY cnt DESC LIMIT 10
  SELECT * FROM alerts WHERE threat_score > 0.8 AND category IN ('malware', 'c2_beacon')
  SELECT * FROM alerts WHERE timestamp > NOW() - 1h AND analyst_action IS NULL

Operators: =, !=, >, <, >=, <=, LIKE, NOT LIKE, IN, NOT IN, IS NULL, IS NOT NULL
Functions: COUNT, SUM, AVG, MIN, MAX, GROUP BY, ORDER BY, LIMIT, OFFSET
Time: NOW(), NOW() - 1h, NOW() - 7d, NOW() - 30d
"""
from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from typing import Any, Optional
import logging

logger = logging.getLogger(__name__)


@dataclass
class QueryResult:
    """Result of a threat hunt query."""
    query: str
    rows: list[dict]
    total_matches: int
    execution_time_ms: float
    columns: list[str] = field(default_factory=list)
    aggregations: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "query": self.query,
            "rows": self.rows[:100],  # Limit output
            "total_matches": self.total_matches,
            "execution_time_ms": round(self.execution_time_ms, 2),
            "columns": self.columns,
            "aggregations": self.aggregations,
        }


class ThreatQueryEngine:
    """Parse and execute threat hunting queries against alert data."""

    # Predefined saved queries
    SAVED_QUERIES = {
        "critical_unacked": {
            "name": "Critical Unacknowledged Alerts",
            "query": "SELECT * FROM alerts WHERE severity = 'critical' AND analyst_action IS NULL ORDER BY threat_score DESC",
            "description": "Find critical alerts that no analyst has reviewed yet",
        },
        "top_threat_ips": {
            "name": "Top Threat IPs",
            "query": "SELECT source_ip, COUNT(*) as alert_count, AVG(threat_score) as avg_score FROM alerts WHERE threat_score > 0.5 GROUP BY source_ip ORDER BY alert_count DESC LIMIT 20",
            "description": "IPs generating the most high-severity alerts",
        },
        "recent_malware": {
            "name": "Recent Malware Detections",
            "query": "SELECT * FROM alerts WHERE category = 'malware' AND timestamp > NOW() - 24h ORDER BY threat_score DESC",
            "description": "Malware alerts from the last 24 hours",
        },
        "phishing_campaigns": {
            "name": "Phishing Campaign Detection",
            "query": "SELECT source_ip, COUNT(*) as count, MIN(timestamp) as first_seen, MAX(timestamp) as last_seen FROM alerts WHERE category = 'phishing' GROUP BY source_ip HAVING count > 3 ORDER BY count DESC",
            "description": "Detect phishing campaigns by grouping repeated source IPs",
        },
        "lateral_movement": {
            "name": "Potential Lateral Movement",
            "query": "SELECT source_ip, COUNT(DISTINCT destination_ip) as unique_targets FROM alerts WHERE category IN ('suspicious_conn', 'port_scan') GROUP BY source_ip HAVING unique_targets > 5",
            "description": "Devices communicating with many unusual destinations",
        },
        "unusual_hours": {
            "name": "After-Hours Activity",
            "query": "SELECT * FROM alerts WHERE HOUR(timestamp) NOT BETWEEN 8 AND 18 AND threat_score > 0.3 ORDER BY threat_score DESC",
            "description": "Suspicious activity outside business hours",
        },
        "high_confidence_noise": {
            "name": "High Confidence False Positives",
            "query": "SELECT * FROM alerts WHERE confidence > 0.9 AND analyst_action = 'false_positive' ORDER BY timestamp DESC",
            "description": "Alerts the AI was very confident about but analysts marked as false",
        },
        "c2_beacons": {
            "name": "C2 Beacon Activity",
            "query": "SELECT source_ip, destination_ip, COUNT(*) as beacon_count, AVG(threat_score) as avg_score FROM alerts WHERE category = 'c2_beacon' GROUP BY source_ip, destination_ip ORDER BY beacon_count DESC",
            "description": "Command and Control beacon patterns",
        },
    }

    def __init__(self):
        self._alerts: list[dict] = []
        self._query_history: list[dict] = []

    def load_alerts(self, alerts: list[dict]):
        """Load alerts to query against."""
        self._alerts = alerts

    def add_alert(self, alert: dict):
        """Add a single alert."""
        self._alerts.append(alert)
        # Keep bounded
        if len(self._alerts) > 50000:
            self._alerts = self._alerts[-30000:]

    def execute(self, query: str) -> QueryResult:
        """Execute a threat hunting query."""
        start = time.time()

        try:
            parsed = self._parse(query)
            results = self._evaluate(parsed)
        except Exception as e:
            logger.error("Unexpected error: %s" % e)
            results = QueryResult(
                query=query,
                rows=[],
                total_matches=0,
                execution_time_ms=0,
                aggregations={"error": str(e)},
            )

        elapsed = (time.time() - start) * 1000
        results.execution_time_ms = elapsed

        # Log query
        self._query_history.append({
            "query": query,
            "results": results.total_matches,
            "time_ms": round(elapsed, 2),
            "timestamp": time.time(),
        })

        return results

    def get_saved_queries(self) -> dict:
        """Get all predefined saved queries."""
        return self.SAVED_QUERIES

    def get_query_history(self, limit: int = 20) -> list[dict]:
        """Get recent query history."""
        return self._query_history[-limit:]

    def get_stats(self) -> dict:
        """Get query engine statistics."""
        return {
            "alerts_loaded": len(self._alerts),
            "total_queries": len(self._query_history),
            "avg_execution_time_ms": (
                round(sum(q["time_ms"] for q in self._query_history) / max(len(self._query_history), 1), 2)
            ),
            "saved_queries": len(self.SAVED_QUERIES),
        }

    #  Parser 

    def _parse(self, query: str) -> dict:
        """Parse a SQL-like query into an AST."""
        query = query.strip().rstrip(";")
        q = query.upper()

        parsed = {
            "select_fields": "*",
            "from_table": "alerts",
            "where_clauses": [],
            "group_by": None,
            "having": None,
            "order_by": None,
            "order_dir": "DESC",
            "limit": 100,
            "offset": 0,
        }

        # SELECT
        select_match = re.match(r"SELECT\s+(.+?)\s+FROM", query, re.IGNORECASE)
        if select_match:
            parsed["select_fields"] = select_match.group(1).strip()

        # WHERE
        where_match = re.search(r"WHERE\s+(.+?)(?:\s+GROUP\s+BY|\s+ORDER\s+BY|\s+HAVING|\s+LIMIT|$)", query, re.IGNORECASE)
        if where_match:
            where_str = where_match.group(1).strip()
            parsed["where_clauses"] = self._parse_where(where_str)

        # GROUP BY
        group_match = re.search(r"GROUP\s+BY\s+(\S+)", query, re.IGNORECASE)
        if group_match:
            parsed["group_by"] = group_match.group(1)

        # HAVING
        having_match = re.search(r"HAVING\s+(.+?)(?:\s+ORDER\s+BY|\s+LIMIT|$)", query, re.IGNORECASE)
        if having_match:
            parsed["having"] = having_match.group(1).strip()

        # ORDER BY
        order_match = re.search(r"ORDER\s+BY\s+(\S+)(?:\s+(ASC|DESC))?", query, re.IGNORECASE)
        if order_match:
            parsed["order_by"] = order_match.group(1)
            parsed["order_dir"] = (order_match.group(2) or "DESC").upper()

        # LIMIT
        limit_match = re.search(r"LIMIT\s+(\d+)", query, re.IGNORECASE)
        if limit_match:
            parsed["limit"] = int(limit_match.group(1))

        # OFFSET
        offset_match = re.search(r"OFFSET\s+(\d+)", query, re.IGNORECASE)
        if offset_match:
            parsed["offset"] = int(offset_match.group(1))

        return parsed

    def _parse_where(self, where_str: str) -> list[dict]:
        """Parse WHERE clause into conditions."""
        clauses = []
        # Split by AND/OR (simple split, not handling parentheses)
        parts = re.split(r"\s+(AND|OR)\s+", where_str, flags=re.IGNORECASE)

        i = 0
        logic = "AND"
        while i < len(parts):
            part = parts[i].strip()
            if part.upper() in ("AND", "OR"):
                logic = part.upper()
                i += 1
                continue

            clause = self._parse_condition(part)
            if clause:
                clause["logic"] = logic
                clauses.append(clause)
            i += 1

        return clauses

    def _parse_condition(self, cond_str: str) -> Optional[dict]:
        """Parse a single condition like 'severity = critical'."""
        cond_str = cond_str.strip()

        # IS NULL / IS NOT NULL
        null_match = re.match(r"(\w+)\s+IS\s+(NOT\s+)?NULL", cond_str, re.IGNORECASE)
        if null_match:
            return {
                "field": null_match.group(1),
                "op": "is_not_null" if null_match.group(2) else "is_null",
                "value": None,
            }

        # NOT IN
        not_in_match = re.match(r"(\w+)\s+NOT\s+IN\s*\((.+)\)", cond_str, re.IGNORECASE)
        if not_in_match:
            values = [v.strip().strip("'\"") for v in not_in_match.group(2).split(",")]
            return {"field": not_in_match.group(1), "op": "not_in", "value": values}

        # IN
        in_match = re.match(r"(\w+)\s+IN\s*\((.+)\)", cond_str, re.IGNORECASE)
        if in_match:
            values = [v.strip().strip("'\"") for v in in_match.group(2).split(",")]
            return {"field": in_match.group(1), "op": "in", "value": values}

        # LIKE / NOT LIKE
        like_match = re.match(r"(\w+)\s+(NOT\s+)?LIKE\s+'(.+)'", cond_str, re.IGNORECASE)
        if like_match:
            op = "not_like" if like_match.group(2) else "like"
            return {"field": like_match.group(1), "op": op, "value": like_match.group(3)}

        # Comparison operators
        comp_match = re.match(r"(\w+)\s*(>=|<=|!=|<>|>|<|=)\s*'?(.+?)'?\s*$", cond_str, re.IGNORECASE)
        if comp_match:
            field_name = comp_match.group(1)
            op = comp_match.group(2)
            value = comp_match.group(3)
            if op == "<>":
                op = "!="
            # Try numeric
            try:
                value = float(value)
            except ValueError as exc:
                logger.warning("Validation/parse error: %s" % exc)
            return {"field": field_name, "op": op, "value": value}

        return None

    #  Evaluator 

    def _evaluate(self, parsed: dict) -> QueryResult:
        """Evaluate the parsed query against loaded alerts."""
        alerts = list(self._alerts)

        # Apply WHERE
        if parsed["where_clauses"]:
            alerts = [a for a in alerts if self._match_where(a, parsed["where_clauses"])]

        total = len(alerts)

        # Apply GROUP BY
        if parsed["group_by"]:
            alerts = self._apply_group_by(alerts, parsed["group_by"], parsed.get("having"), parsed["select_fields"])
        else:
            # Apply SELECT
            if parsed["select_fields"] != "*":
                alerts = self._apply_select(alerts, parsed["select_fields"])

        # Apply ORDER BY
        if parsed["order_by"]:
            reverse = parsed["order_dir"] == "DESC"
            try:
                alerts.sort(key=lambda a: a.get(parsed["order_by"], 0), reverse=reverse)
            except TypeError as exc:
                logger.warning("Validation/parse error: %s" % exc)

        # Apply LIMIT/OFFSET
        offset = parsed["offset"]
        limit = parsed["limit"]
        alerts = alerts[offset:offset + limit]

        # Extract columns
        columns = []
        if alerts:
            columns = list(alerts[0].keys()) if isinstance(alerts[0], dict) else []

        return QueryResult(
            query=parsed.get("_raw", ""),
            rows=alerts,
            total_matches=total,
            execution_time_ms=0,
            columns=columns,
        )

    def _match_where(self, alert: dict, clauses: list[dict]) -> bool:
        """Check if an alert matches all WHERE clauses."""
        if not clauses:
            return True

        result = True
        current_logic = "AND"

        for clause in clauses:
            match = self._match_condition(alert, clause)
            logic = clause.get("logic", "AND")

            if logic == "AND":
                result = result and match
            else:
                result = result or match

        return result

    def _match_condition(self, alert: dict, clause: dict) -> bool:
        """Check if a single condition matches."""
        field = clause["field"]
        op = clause["op"]
        expected = clause["value"]

        # Handle HOUR() function
        if field.startswith("HOUR("):
            ts_field = field[5:-1]
            actual = alert.get(ts_field, 0)
            if isinstance(actual, (int, float)):
                import datetime
                hour = datetime.datetime.fromtimestamp(actual).hour if actual > 1e9 else 0
                if op == "not_between":
                    lo, hi = expected
                    return not (lo <= hour <= hi)
                return True
            return False

        actual = alert.get(field)

        try:
            if op == "=":
                return str(actual) == str(expected)
            elif op == "!=":
                return str(actual) != str(expected)
            elif op == ">":
                return float(actual) > float(expected)
            elif op == ">=":
                return float(actual) >= float(expected)
            elif op == "<":
                return float(actual) < float(expected)
            elif op == "<=":
                return float(actual) <= float(expected)
            elif op == "like":
                pattern = str(expected).replace("%", ".*")
                return bool(re.search(pattern, str(actual), re.IGNORECASE))
            elif op == "not_like":
                pattern = str(expected).replace("%", ".*")
                return not bool(re.search(pattern, str(actual), re.IGNORECASE))
            elif op == "in":
                return str(actual) in [str(v) for v in expected]
            elif op == "not_in":
                return str(actual) not in [str(v) for v in expected]
            elif op == "is_null":
                return actual is None
            elif op == "is_not_null":
                return actual is not None
        except Exception as exc:
            logger.error(f"Error in query_engine: {exc}")
            return False
        return False

    def _apply_select(self, alerts: list[dict], fields: str) -> list[dict]:
        """Apply SELECT to limit fields."""
        if fields == "*":
            return alerts
        field_list = [f.strip() for f in fields.split(",")]
        # Handle COUNT(*)
        if any("COUNT(" in f.upper() for f in field_list):
            return alerts  # GROUP BY handles this
        return [{f: a.get(f) for f in field_list if f in a or f == "*"} for a in alerts]

    def _apply_group_by(self, alerts: list[dict], group_field: str,
                        having: Optional[str], select_fields: str) -> list[dict]:
        """Apply GROUP BY with aggregation."""
        groups = {}
        for alert in alerts:
            key = alert.get(group_field, "unknown")
            if key not in groups:
                groups[key] = []
            groups[key].append(alert)

        # Parse SELECT for aggregations
        agg_fields = []
        if select_fields and select_fields != "*":
            for f in select_fields.split(","):
                f = f.strip()
                if "COUNT(" in f.upper():
                    agg_fields.append(("count", f.split(" AS ")[-1].strip() if " AS " in f else "count"))
                elif "AVG(" in f.upper():
                    agg_fields.append(("avg", f.split(" AS ")[-1].strip() if " AS " in f else "avg"))
                elif "SUM(" in f.upper():
                    agg_fields.append(("sum", f.split(" AS ")[-1].strip() if " AS " in f else "sum"))
                elif "MIN(" in f.upper():
                    agg_fields.append(("min", f.split(" AS ")[-1].strip() if " AS " in f else "min"))
                elif "MAX(" in f.upper():
                    agg_fields.append(("max", f.split(" AS ")[-1].strip() if " AS " in f else "max"))
                else:
                    agg_fields.append(("field", f))

        results = []
        for key, group_alerts in groups.items():
            row = {group_field: key}

            for agg_type, agg_name in agg_fields:
                if agg_type == "count":
                    row[agg_name] = len(group_alerts)
                elif agg_type == "avg":
                    # Try to average threat_score or a numeric field
                    vals = [a.get("threat_score", 0) for a in group_alerts]
                    row[agg_name] = round(sum(vals) / max(len(vals), 1), 3)
                elif agg_type == "sum":
                    vals = [a.get("threat_score", 0) for a in group_alerts]
                    row[agg_name] = round(sum(vals), 3)
                elif agg_type == "min":
                    vals = [a.get("threat_score", 0) for a in group_alerts]
                    row[agg_name] = min(vals) if vals else 0
                elif agg_type == "max":
                    vals = [a.get("threat_score", 0) for a in group_alerts]
                    row[agg_name] = max(vals) if vals else 0
                elif agg_type == "field":
                    if group_alerts:
                        row[agg_name] = group_alerts[0].get(agg_name, "")

            # Add additional useful fields from first alert
            if group_alerts:
                for k in ["first_seen", "last_seen", "timestamp"]:
                    if k not in row:
                        row[k] = group_alerts[0].get(k)

            # Apply HAVING
            if having:
                having_match = re.match(r"(\w+)\s*([><=!]+)\s*(\d+)", having)
                if having_match:
                    h_field = having_match.group(1)
                    h_op = having_match.group(2)
                    h_val = float(having_match.group(3))
                    actual = row.get(h_field, 0)
                    if h_op == ">" and not (actual > h_val):
                        continue
                    elif h_op == ">=" and not (actual >= h_val):
                        continue
                    elif h_op == "<" and not (actual < h_val):
                        continue
                    elif h_op == "<=" and not (actual <= h_val):
                        continue
                    elif h_op == "=" and not (actual == h_val):
                        continue

            results.append(row)

        return results


# Singleton
threat_query_engine = ThreatQueryEngine()
