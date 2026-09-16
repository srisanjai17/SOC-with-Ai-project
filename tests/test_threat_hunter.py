"""
Comprehensive unit tests for the Threat Hunting Engine.
Covers: QueryCondition, QueryFilter, Aggregation, HuntQuery, HuntResult,
        ThreatHunter, custom queries, anomaly detection, recommendations.
"""
import time
import re
import pytest
from collections import defaultdict

from src.hunting.threat_hunter import (
    QueryOperator, AggregationType, QueryCondition, QueryFilter,
    Aggregation, HuntQuery, HuntResult, ThreatHunter, threat_hunter,
)


#  Fixtures 

@pytest.fixture
def hunter():
    """Fresh ThreatHunter instance (no singleton state)."""
    return ThreatHunter()


@pytest.fixture
def sample_events():
    """Sample network events for testing."""
    return [
        {"src_ip": "192.168.1.10", "dst_ip": "192.168.1.20", "dst_port": 445, "protocol": "TCP", "length": 1024, "threat_score": 0.8, "threat_category": "c2_beacon"},
        {"src_ip": "192.168.1.10", "dst_ip": "192.168.1.20", "dst_port": 3389, "protocol": "TCP", "length": 2048, "threat_score": 0.9, "threat_category": "lateral_movement"},
        {"src_ip": "10.0.0.5", "dst_ip": "8.8.8.8", "dst_port": 53, "protocol": "DNS", "length": 150, "threat_score": 0.1, "threat_category": "normal"},
        {"src_ip": "192.168.1.50", "dst_ip": "185.220.101.1", "dst_port": 4444, "protocol": "TCP", "length": 256, "threat_score": 0.95, "threat_category": "c2_beacon"},
        {"src_ip": "192.168.1.50", "dst_ip": "185.220.101.1", "dst_port": 4444, "protocol": "TCP", "length": 512, "threat_score": 0.92, "threat_category": "c2_beacon"},
        {"src_ip": "172.16.0.1", "dst_ip": "192.168.1.30", "dst_port": 22, "protocol": "TCP", "length": 512, "threat_score": 0.3, "threat_category": "normal"},
        {"src_ip": "192.168.1.10", "dst_ip": "192.168.1.20", "dst_port": 445, "protocol": "TCP", "length": 15000, "threat_score": 0.7, "threat_category": "suspicious_file"},
        {"src_ip": "10.0.0.99", "dst_ip": "203.0.113.50", "dst_port": 80, "protocol": "HTTP", "length": 60000, "threat_score": 0.4, "threat_category": "normal"},
        {"src_ip": "192.168.1.10", "dst_ip": "192.168.1.40", "dst_port": 445, "protocol": "TCP", "length": 500, "threat_score": 0.6, "threat_category": "malware"},
        {"src_ip": "192.168.1.10", "dst_ip": "192.168.1.40", "dst_port": 445, "protocol": "TCP", "length": 500, "threat_score": 0.6, "threat_category": "malware"},
    ]


@pytest.fixture
def heavy_events():
    """Events with one IP having high volume for anomaly detection."""
    events = []
    # Normal IPs with few events
    for i in range(5):
        events.append({"src_ip": f"192.168.1.{i+1}", "dst_ip": "10.0.0.1", "dst_port": 80, "protocol": "TCP", "length": 100})
    # One IP with many events (>3x average)
    for i in range(30):
        events.append({"src_ip": "192.168.1.99", "dst_ip": "10.0.0.1", "dst_port": 80, "protocol": "TCP", "length": 100})
    return events


#  QueryOperator Tests 

class TestQueryOperator:
    def test_operator_enum_values(self):
        assert QueryOperator.EQ.value == "=="
        assert QueryOperator.NEQ.value == "!="
        assert QueryOperator.GT.value == ">"
        assert QueryOperator.LT.value == "<"
        assert QueryOperator.GTE.value == ">="
        assert QueryOperator.LTE.value == "<="
        assert QueryOperator.CONTAINS.value == "contains"
        assert QueryOperator.STARTS_WITH.value == "startswith"
        assert QueryOperator.ENDS_WITH.value == "endswith"
        assert QueryOperator.REGEX.value == "matches"
        assert QueryOperator.IN.value == "in"
        assert QueryOperator.BETWEEN.value == "between"


#  QueryCondition Tests 

class TestQueryCondition:
    def test_eq_match(self):
        cond = QueryCondition("src_ip", QueryOperator.EQ, "192.168.1.10")
        assert cond.matches({"src_ip": "192.168.1.10"}) is True
        assert cond.matches({"src_ip": "192.168.1.20"}) is False

    def test_eq_type_coercion(self):
        cond = QueryCondition("dst_port", QueryOperator.EQ, "445")
        assert cond.matches({"dst_port": 445}) is True

    def test_neq_match(self):
        cond = QueryCondition("protocol", QueryOperator.NEQ, "UDP")
        assert cond.matches({"protocol": "TCP"}) is True
        assert cond.matches({"protocol": "UDP"}) is False

    def test_gt_match(self):
        cond = QueryCondition("length", QueryOperator.GT, 1000)
        assert cond.matches({"length": 1500}) is True
        assert cond.matches({"length": 500}) is False
        assert cond.matches({"length": 1000}) is False

    def test_lt_match(self):
        cond = QueryCondition("threat_score", QueryOperator.LT, 0.5)
        assert cond.matches({"threat_score": 0.3}) is True
        assert cond.matches({"threat_score": 0.7}) is False

    def test_gte_match(self):
        cond = QueryCondition("length", QueryOperator.GTE, 1000)
        assert cond.matches({"length": 1000}) is True
        assert cond.matches({"length": 999}) is False

    def test_lte_match(self):
        cond = QueryCondition("length", QueryOperator.LTE, 1000)
        assert cond.matches({"length": 1000}) is True
        assert cond.matches({"length": 1001}) is False

    def test_contains_match(self):
        cond = QueryCondition("src_ip", QueryOperator.CONTAINS, "192.168")
        assert cond.matches({"src_ip": "192.168.1.10"}) is True
        assert cond.matches({"src_ip": "10.0.0.1"}) is False

    def test_contains_case_insensitive(self):
        cond = QueryCondition("protocol", QueryOperator.CONTAINS, "tcp")
        assert cond.matches({"protocol": "TCP"}) is True

    def test_startswith_match(self):
        cond = QueryCondition("src_ip", QueryOperator.STARTS_WITH, "192.168.")
        assert cond.matches({"src_ip": "192.168.1.10"}) is True
        assert cond.matches({"src_ip": "10.0.0.1"}) is False

    def test_startswith_case_insensitive(self):
        cond = QueryCondition("protocol", QueryOperator.STARTS_WITH, "dn")
        assert cond.matches({"protocol": "DNS"}) is True

    def test_endswith_match(self):
        cond = QueryCondition("dst_ip", QueryOperator.ENDS_WITH, ".10")
        assert cond.matches({"dst_ip": "192.168.1.10"}) is True
        assert cond.matches({"dst_ip": "192.168.1.20"}) is False

    def test_regex_match(self):
        cond = QueryCondition("src_ip", QueryOperator.REGEX, r"^192\.168\.\d+\.\d+$")
        assert cond.matches({"src_ip": "192.168.1.10"}) is True
        assert cond.matches({"src_ip": "10.0.0.1"}) is False

    def test_in_match(self):
        cond = QueryCondition("dst_port", QueryOperator.IN, [22, 80, 443])
        assert cond.matches({"dst_port": 22}) is True
        assert cond.matches({"dst_port": 445}) is False

    def test_between_match(self):
        cond = QueryCondition("length", QueryOperator.BETWEEN, [100, 1000])
        assert cond.matches({"length": 500}) is True
        assert cond.matches({"length": 100}) is True
        assert cond.matches({"length": 1000}) is True
        assert cond.matches({"length": 50}) is False

    def test_negated_condition(self):
        cond = QueryCondition("src_ip", QueryOperator.EQ, "192.168.1.10", negated=True)
        assert cond.matches({"src_ip": "192.168.1.10"}) is False
        assert cond.matches({"src_ip": "10.0.0.1"}) is True

    def test_missing_field_returns_false(self):
        cond = QueryCondition("nonexistent", QueryOperator.EQ, "value")
        assert cond.matches({"src_ip": "10.0.0.1"}) is False

    def test_none_field_returns_false(self):
        cond = QueryCondition("field", QueryOperator.EQ, "value")
        assert cond.matches({"field": None}) is False


#  QueryFilter Tests 

class TestQueryFilter:
    def test_empty_filter_matches_all(self):
        f = QueryFilter([])
        assert f.matches({"any": "data"}) is True

    def test_and_logic_all_match(self):
        f = QueryFilter([
            QueryCondition("src_ip", QueryOperator.EQ, "192.168.1.10"),
            QueryCondition("dst_port", QueryOperator.EQ, 445),
        ], "AND")
        assert f.matches({"src_ip": "192.168.1.10", "dst_port": 445}) is True

    def test_and_logic_one_fails(self):
        f = QueryFilter([
            QueryCondition("src_ip", QueryOperator.EQ, "192.168.1.10"),
            QueryCondition("dst_port", QueryOperator.EQ, 445),
        ], "AND")
        assert f.matches({"src_ip": "192.168.1.10", "dst_port": 80}) is False

    def test_or_logic_one_matches(self):
        f = QueryFilter([
            QueryCondition("src_ip", QueryOperator.EQ, "192.168.1.10"),
            QueryCondition("dst_port", QueryOperator.EQ, 445),
        ], "OR")
        assert f.matches({"src_ip": "10.0.0.1", "dst_port": 445}) is True

    def test_or_logic_none_match(self):
        f = QueryFilter([
            QueryCondition("src_ip", QueryOperator.EQ, "192.168.1.10"),
            QueryCondition("dst_port", QueryOperator.EQ, 445),
        ], "OR")
        assert f.matches({"src_ip": "10.0.0.1", "dst_port": 80}) is False

    def test_filter_with_single_condition(self):
        f = QueryFilter([
            QueryCondition("threat_score", QueryOperator.GT, 0.5),
        ])
        assert f.matches({"threat_score": 0.8}) is True
        assert f.matches({"threat_score": 0.3}) is False


#  Aggregation Tests 

class TestAggregation:
    def test_count_total(self):
        events = [{"src_ip": "a"}, {"src_ip": "b"}, {"src_ip": "c"}]
        agg = Aggregation(AggregationType.COUNT)
        assert agg.apply(events) == 3

    def test_count_empty(self):
        agg = Aggregation(AggregationType.COUNT)
        assert agg.apply([]) == 0

    def test_count_group_by(self):
        events = [
            {"src_ip": "a", "dst_ip": "x"},
            {"src_ip": "a", "dst_ip": "y"},
            {"src_ip": "b", "dst_ip": "x"},
        ]
        agg = Aggregation(AggregationType.COUNT, group_by=["src_ip"])
        result = agg.apply(events)
        assert result[("a",)] == 2
        assert result[("b",)] == 1

    def test_count_group_by_two_fields(self):
        events = [
            {"src_ip": "a", "dst_ip": "x"},
            {"src_ip": "a", "dst_ip": "x"},
            {"src_ip": "a", "dst_ip": "y"},
        ]
        agg = Aggregation(AggregationType.COUNT, group_by=["src_ip", "dst_ip"])
        result = agg.apply(events)
        assert result[("a", "x")] == 2
        assert result[("a", "y")] == 1

    def test_sum(self):
        events = [{"length": 100}, {"length": 200}, {"length": 300}]
        agg = Aggregation(AggregationType.SUM, agg_field="length")
        assert agg.apply(events) == 600

    def test_sum_missing_field(self):
        events = [{"length": 100}, {"other": 200}]
        agg = Aggregation(AggregationType.SUM, agg_field="length")
        assert agg.apply(events) == 100

    def test_avg(self):
        events = [{"length": 100}, {"length": 200}, {"length": 300}]
        agg = Aggregation(AggregationType.AVG, agg_field="length")
        assert agg.apply(events) == 200

    def test_avg_empty(self):
        agg = Aggregation(AggregationType.AVG, agg_field="length")
        assert agg.apply([]) == 0

    def test_min(self):
        events = [{"length": 300}, {"length": 100}, {"length": 200}]
        agg = Aggregation(AggregationType.MIN, agg_field="length")
        assert agg.apply(events) == 100

    def test_max(self):
        events = [{"length": 100}, {"length": 300}, {"length": 200}]
        agg = Aggregation(AggregationType.MAX, agg_field="length")
        assert agg.apply(events) == 300

    def test_distinct(self):
        events = [{"src_ip": "a"}, {"src_ip": "b"}, {"src_ip": "a"}]
        agg = Aggregation(AggregationType.DISTINCT, agg_field="src_ip")
        result = agg.apply(events)
        assert set(result) == {"a", "b"}

    def test_distinct_limit(self):
        events = [{"src_ip": f"ip{i}"} for i in range(200)]
        agg = Aggregation(AggregationType.DISTINCT, agg_field="src_ip", limit=5)
        result = agg.apply(events)
        assert len(result) == 5

    def test_top(self):
        events = [{"src_ip": "a"}, {"src_ip": "a"}, {"src_ip": "b"}, {"src_ip": "a"}, {"src_ip": "b"}]
        agg = Aggregation(AggregationType.TOP, agg_field="src_ip")
        result = agg.apply(events)
        keys = list(result.keys())
        assert keys[0] == "a"
        assert result["a"] == 3

    def test_bottom(self):
        events = [{"src_ip": "a"}, {"src_ip": "a"}, {"src_ip": "b"}, {"src_ip": "a"}]
        agg = Aggregation(AggregationType.BOTTOM, agg_field="src_ip")
        result = agg.apply(events)
        keys = list(result.keys())
        assert keys[0] == "b"
        assert result["b"] == 1

    def test_percentile(self):
        events = [{"length": i * 10} for i in range(100)]
        agg = Aggregation(AggregationType.PERCENTILE, agg_field="length")
        result = agg.apply(events)
        assert result >= 900  # 95th percentile of 0..990

    def test_percentile_empty(self):
        agg = Aggregation(AggregationType.PERCENTILE, agg_field="length")
        assert agg.apply([]) == 0


#  HuntQuery Tests 

class TestHuntQuery:
    def test_to_dict(self):
        q = HuntQuery(
            query_id="q1", name="Test", description="desc",
            query_text="SELECT *", filter=QueryFilter([]),
        )
        d = q.to_dict()
        assert d["query_id"] == "q1"
        assert d["name"] == "Test"
        assert d["mitre_tactics"] == []
        assert d["run_count"] == 0

    def test_default_values(self):
        q = HuntQuery(query_id="q1", name="T", description="d", query_text="", filter=QueryFilter([]))
        assert q.time_range == "24h"
        assert q.severity == "medium"
        assert q.created_by == "system"
        assert q.created_at > 0


#  HuntResult Tests 

class TestHuntResult:
    def test_to_dict(self):
        r = HuntResult(
            query_id="q1", query_name="Test",
            events_matched=10, events_total=100,
            match_rate=10.0, execution_time_ms=5.5,
            results=[{"a": 1}], anomalies=[], recommendations=["rec1"],
        )
        d = r.to_dict()
        assert d["events_matched"] == 10
        assert d["match_rate"] == 10.0
        assert d["results_count"] == 1
        assert d["recommendations"] == ["rec1"]


#  ThreatHunter Core Tests 

class TestThreatHunterInit:
    def test_singleton_exists(self):
        assert threat_hunter is not None

    def test_fresh_hunter_has_builtin_queries(self, hunter):
        queries = hunter.get_queries()
        assert len(queries) == 8

    def test_builtin_query_ids(self, hunter):
        ids = [q["query_id"] for q in hunter.get_queries()]
        assert "hunt_001" in ids
        assert "hunt_008" in ids

    def test_initial_stats(self, hunter):
        stats = hunter.get_stats()
        assert stats["total_queries"] == 0
        assert stats["stored_events"] == 0
        assert stats["saved_queries"] == 8


class TestEventStorage:
    def test_add_single_event(self, hunter):
        hunter.add_event({"src_ip": "10.0.0.1"})
        assert hunter.get_stats()["stored_events"] == 1

    def test_add_bulk_events(self, hunter):
        events = [{"src_ip": f"10.0.0.{i}"} for i in range(100)]
        hunter.add_events(events)
        assert hunter.get_stats()["stored_events"] == 100

    def test_event_store_cap_at_100k(self, hunter):
        # Add more than 100K events
        events = [{"src_ip": "10.0.0.1", "i": i} for i in range(100001)]
        hunter.add_events(events)
        stats = hunter.get_stats()
        assert stats["stored_events"] == 100000

    def test_single_event_pushes_old_out(self, hunter):
        # Fill to 100K then add one more
        events = [{"src_ip": "10.0.0.1", "i": i} for i in range(100000)]
        hunter.add_events(events)
        hunter.add_event({"src_ip": "new"})
        assert hunter.get_stats()["stored_events"] == 100000


class TestExecuteQuery:
    def test_execute_saved_query(self, hunter, sample_events):
        hunter.add_events(sample_events)
        result = hunter.execute_query("hunt_001")  # Lateral movement
        assert result is not None
        assert result.events_total == len(sample_events)
        assert result.events_matched >= 0
        assert result.execution_time_ms >= 0

    def test_execute_nonexistent_query(self, hunter):
        result = hunter.execute_query("nonexistent")
        assert result is None

    def test_execute_query_updates_stats(self, hunter, sample_events):
        hunter.add_events(sample_events)
        hunter.execute_query("hunt_001")
        stats = hunter.get_stats()
        assert stats["total_queries"] == 1
        assert stats["total_events_scanned"] == len(sample_events)

    def test_execute_query_updates_run_count(self, hunter, sample_events):
        hunter.add_events(sample_events)
        q_before = [q for q in hunter.get_queries() if q["query_id"] == "hunt_001"][0]
        hunter.execute_query("hunt_001")
        q_after = [q for q in hunter.get_queries() if q["query_id"] == "hunt_001"][0]
        assert q_after["run_count"] == q_before["run_count"] + 1

    def test_execute_query_with_matching_events(self, hunter):
        hunter.add_events([
            {"src_ip": "192.168.1.10", "dst_ip": "192.168.1.20", "dst_port": 445, "protocol": "TCP", "length": 100},
            {"src_ip": "192.168.1.30", "dst_ip": "192.168.1.40", "dst_port": 3389, "protocol": "TCP", "length": 100},
        ])
        result = hunter.execute_query("hunt_001")  # Lateral movement: internal RDP/SMB
        assert result.events_matched == 2
        assert result.match_rate == 100.0

    def test_execute_c2_query_matches_threat_category(self, hunter):
        hunter.add_events([
            {"src_ip": "10.0.0.1", "threat_category": "c2_beacon", "dst_port": 80},
            {"src_ip": "10.0.0.2", "threat_category": "normal", "dst_port": 80},
        ])
        result = hunter.execute_query("hunt_002")  # C2 beacon
        assert result.events_matched == 1

    def test_execute_exfiltration_query(self, hunter):
        hunter.add_events([
            {"src_ip": "192.168.1.10", "dst_ip": "8.8.8.8", "length": 50000},
            {"src_ip": "192.168.1.10", "dst_ip": "192.168.1.20", "length": 50000},
        ])
        result = hunter.execute_query("hunt_003")  # Data exfiltration
        assert result.events_matched == 1  # Only external transfer

    def test_execute_brute_force_query(self, hunter):
        hunter.add_events([
            {"dst_port": 22, "threat_score": 0.8},
            {"dst_port": 22, "threat_score": 0.2},
        ])
        result = hunter.execute_query("hunt_004")
        assert result.events_matched == 1  # Only high threat score

    def test_execute_dns_tunnel_query(self, hunter):
        hunter.add_events([
            {"protocol": "DNS", "length": 200},
            {"protocol": "TCP", "length": 200},
        ])
        result = hunter.execute_query("hunt_005")
        assert result.events_matched == 1

    def test_execute_malware_download_query(self, hunter):
        hunter.add_events([
            {"threat_category": "malware"},
            {"threat_category": "malware_download"},
            {"threat_category": "normal"},
        ])
        result = hunter.execute_query("hunt_007")
        assert result.events_matched == 2

    def test_execute_query_returns_aggregation(self, hunter):
        hunter.add_events([
            {"src_ip": "192.168.1.10", "dst_ip": "192.168.1.20", "dst_port": 445, "protocol": "TCP"},
            {"src_ip": "192.168.1.30", "dst_ip": "192.168.1.40", "dst_port": 3389, "protocol": "TCP"},
        ])
        result = hunter.execute_query("hunt_001")
        assert result.aggregation_result is not None

    def test_execute_query_returns_recommendations(self, hunter):
        hunter.add_events([
            {"src_ip": "192.168.1.10", "dst_ip": "192.168.1.20", "dst_port": 445, "protocol": "TCP"},
        ])
        result = hunter.execute_query("hunt_001")
        assert len(result.recommendations) > 0

    def test_recent_results_populated(self, hunter, sample_events):
        hunter.add_events(sample_events)
        hunter.execute_query("hunt_001")
        results = hunter.get_recent_results()
        assert len(results) == 1


class TestCustomQuery:
    def test_custom_query_eq(self, hunter):
        hunter.add_events([
            {"src_ip": "10.0.0.1", "protocol": "TCP"},
            {"src_ip": "10.0.0.2", "protocol": "UDP"},
        ])
        result = hunter.custom_query("SELECT * WHERE src_ip == '10.0.0.1'")
        assert result.events_matched == 1

    def test_custom_query_gt(self, hunter):
        hunter.add_events([
            {"length": 500},
            {"length": 1500},
            {"length": 2500},
        ])
        result = hunter.custom_query("SELECT * WHERE length > 1000")
        assert result.events_matched == 2

    def test_custom_query_and(self, hunter):
        hunter.add_events([
            {"src_ip": "10.0.0.1", "dst_port": 445},
            {"src_ip": "10.0.0.1", "dst_port": 80},
            {"src_ip": "10.0.0.2", "dst_port": 445},
        ])
        result = hunter.custom_query("SELECT * WHERE src_ip == '10.0.0.1' AND dst_port == 445")
        assert result.events_matched == 1

    def test_custom_query_no_match(self, hunter):
        hunter.add_events([{"src_ip": "10.0.0.1"}])
        result = hunter.custom_query("SELECT * WHERE src_ip == '10.0.0.2'")
        assert result.events_matched == 0

    def test_custom_query_empty_store(self, hunter):
        result = hunter.custom_query("SELECT * WHERE src_ip == '10.0.0.1'")
        assert result.events_matched == 0
        assert result.events_total == 0

    def test_custom_query_neq(self, hunter):
        hunter.add_events([
            {"protocol": "TCP"},
            {"protocol": "UDP"},
            {"protocol": "TCP"},
        ])
        result = hunter.custom_query("SELECT * WHERE protocol != 'UDP'")
        assert result.events_matched == 2

    def test_custom_query_lte(self, hunter):
        hunter.add_events([{"length": 100}, {"length": 200}, {"length": 300}])
        result = hunter.custom_query("SELECT * WHERE length <= 200")
        assert result.events_matched == 2


#  Anomaly Detection Tests 

class TestAnomalyDetection:
    def test_volume_anomaly_detected(self, hunter):
        # Build events that match a query filter (port scanning: dst_port < 1024, external src)
        events = []
        # Normal IPs with few events (external)
        for i in range(5):
            events.append({"src_ip": f"10.0.0.{i+1}", "dst_ip": "192.168.1.1", "dst_port": 80, "protocol": "TCP", "length": 100})
        # One IP with many events (>3x average)
        for i in range(30):
            events.append({"src_ip": "10.0.0.99", "dst_ip": "192.168.1.1", "dst_port": 80, "protocol": "TCP", "length": 100})
        hunter.add_events(events)
        result = hunter.execute_query("hunt_006")  # Port scanning: external src, dst_port < 1024
        anomaly_types = [a["type"] for a in result.anomalies]
        assert "volume_anomaly" in anomaly_types

    def test_suspicious_port_detected(self, hunter):
        # C2 beacon query matches threat_category OR dst_port in (4444,5555,...)
        # The OR filter means dst_port 4444 matches even without threat_category
        events = [{"dst_port": 4444, "src_ip": "10.0.0.1", "threat_category": "c2_beacon"} for _ in range(10)]
        hunter.add_events(events)
        result = hunter.execute_query("hunt_002")
        port_anomalies = [a for a in result.anomalies if a["type"] == "suspicious_port"]
        assert len(port_anomalies) > 0

    def test_no_anomalies_normal_traffic(self, hunter):
        hunter.add_events([
            {"src_ip": "10.0.0.1", "dst_port": 80},
            {"src_ip": "10.0.0.2", "dst_port": 443},
        ])
        result = hunter.execute_query("hunt_008")
        assert len(result.anomalies) == 0


#  Recommendations Tests 

class TestRecommendations:
    def test_lateral_movement_recs(self, hunter):
        hunter.add_events([
            {"src_ip": "192.168.1.10", "dst_ip": "192.168.1.20", "dst_port": 445, "protocol": "TCP"},
        ])
        result = hunter.execute_query("hunt_001")
        recs = " ".join(result.recommendations)
        assert "RDP" in recs or "SMB" in recs or "connection" in recs.lower()

    def test_c2_recs(self, hunter):
        hunter.add_events([{"threat_category": "c2_beacon", "src_ip": "10.0.0.1"}])
        result = hunter.execute_query("hunt_002")
        recs = " ".join(result.recommendations)
        assert "C2" in recs or "firewall" in recs.lower()

    def test_exfiltration_recs(self, hunter):
        hunter.add_events([
            {"src_ip": "192.168.1.10", "dst_ip": "8.8.8.8", "length": 50000},
        ])
        result = hunter.execute_query("hunt_003")
        recs = " ".join(result.recommendations)
        assert "DLP" in recs or "transfer" in recs.lower()

    def test_brute_force_recs(self, hunter):
        hunter.add_events([
            {"dst_port": 22, "threat_score": 0.8},
        ])
        result = hunter.execute_query("hunt_004")
        recs = " ".join(result.recommendations)
        assert "MFA" in recs or "password" in recs.lower()

    def test_high_volume_recs(self, hunter):
        # Add > 100 matching events
        events = [{"dst_port": 22, "threat_score": 0.6, "src_ip": f"10.0.0.{i}"} for i in range(150)]
        hunter.add_events(events)
        result = hunter.execute_query("hunt_004")
        recs = " ".join(result.recommendations)
        assert "volume" in recs.lower() or "investigate" in recs.lower()


#  Thread Safety Tests 

class TestThreadSafety:
    def test_concurrent_add_events(self, hunter):
        import threading
        threads = []
        for _ in range(5):
            t = threading.Thread(target=lambda: hunter.add_events(
                [{"src_ip": "10.0.0.1"} for _ in range(100)]
            ))
            threads.append(t)
            t.start()
        for t in threads:
            t.join()
        assert hunter.get_stats()["stored_events"] == 500

    def test_concurrent_execute(self, hunter):
        hunter.add_events([{"src_ip": "192.168.1.10", "dst_ip": "192.168.1.20", "dst_port": 445, "protocol": "TCP"} for _ in range(50)])
        import threading
        results = []
        def run():
            r = hunter.execute_query("hunt_001")
            results.append(r)
        threads = [threading.Thread(target=run) for _ in range(5)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert len(results) == 5
        assert all(r is not None for r in results)


#  Stats Tests 

class TestStats:
    def test_stats_track_avg_execution_time(self, hunter, sample_events):
        hunter.add_events(sample_events)
        hunter.execute_query("hunt_001")
        stats = hunter.get_stats()
        assert stats["avg_execution_time_ms"] >= 0
        assert stats["total_queries"] == 1

    def test_stats_increment_on_multiple_queries(self, hunter, sample_events):
        hunter.add_events(sample_events)
        hunter.execute_query("hunt_001")
        hunter.execute_query("hunt_002")
        stats = hunter.get_stats()
        assert stats["total_queries"] == 2

    def test_saved_queries_count(self, hunter):
        stats = hunter.get_stats()
        assert stats["saved_queries"] == 8
