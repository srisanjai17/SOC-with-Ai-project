"""
Comprehensive tests for the Automated Response Engine.

Tests cover:
  - Rule condition evaluation (AND/OR, ==, >=)
  - IP blocking and expiry
  - Device quarantine
  - Endpoint isolation
  - Credential reset, SOC escalation, CISO notification, forensics
  - Rollback of actions
  - Cooldown mechanism
  - Rule enable/disable
  - Stats tracking and event history
  - Edge cases and error handling
"""
from __future__ import annotations

import time
import pytest
from unittest.mock import patch

from src.network.response_engine import (
    AutomatedResponseEngine,
    ResponseAction,
    ResponseEvent,
    ResponseRule,
    ResponseStatus,
    response_engine,
)


#  Helpers 


def _fresh_engine() -> AutomatedResponseEngine:
    """Return a clean engine with default rules and no state."""
    return AutomatedResponseEngine()


def _make_threat(
    classification: str = "malware",
    confidence: float = 0.8,
    threat_type: str = "known_malicious_ip",
    src_ip: str = "10.0.0.100",
):
    return {
        "classification": classification,
        "confidence": confidence,
        "threat_type": threat_type,
        "src_ip": src_ip,
    }


#  Rule Setup 


class TestRuleSetup:
    def test_default_rules_loaded(self):
        engine = _fresh_engine()
        stats = engine.get_stats()
        assert stats["total_rules"] == 5
        assert stats["active_rules"] == 5

    def test_default_rule_ids(self):
        engine = _fresh_engine()
        assert "R001" in engine._rules
        assert "R002" in engine._rules
        assert "R003" in engine._rules
        assert "R004" in engine._rules
        assert "R005" in engine._rules

    def test_default_rule_auto_approve_flags(self):
        engine = _fresh_engine()
        assert engine._rules["R001"].auto_approve is True
        assert engine._rules["R002"].auto_approve is True
        assert engine._rules["R003"].auto_approve is False
        assert engine._rules["R004"].auto_approve is True
        assert engine._rules["R005"].auto_approve is False

    def test_add_custom_rule(self):
        engine = _fresh_engine()
        engine._rules["CUSTOM"] = ResponseRule(
            rule_id="CUSTOM",
            name="Custom Test Rule",
            condition="classification == 'test'",
            actions=["log_activity"],
            cooldown_seconds=0,
            enabled=True,
            auto_approve=True,
        )
        events = engine.evaluate_threat(
            threat_event_id="t1",
            src_ip="1.2.3.4",
            classification="test",
            confidence=0.5,
            threat_type="unknown",
        )
        assert len(events) == 1
        assert events[0].action == "log_activity"


#  Condition Evaluation 


class TestConditionEvaluation:
    def test_simple_equality(self):
        engine = _fresh_engine()
        assert engine._evaluate_condition(
            "classification == 'malware'", "malware", 0.5, "unknown"
        )
        assert not engine._evaluate_condition(
            "classification == 'malware'", "phishing", 0.5, "unknown"
        )

    def test_confidence_threshold(self):
        engine = _fresh_engine()
        assert engine._evaluate_condition(
            "confidence >= 0.7", "malware", 0.8, "unknown"
        )
        assert engine._evaluate_condition(
            "confidence >= 0.7", "malware", 0.7, "unknown"
        )
        assert not engine._evaluate_condition(
            "confidence >= 0.7", "malware", 0.69, "unknown"
        )

    def test_and_condition(self):
        engine = _fresh_engine()
        cond = "classification == 'malware' AND confidence >= 0.6"
        assert engine._evaluate_condition(cond, "malware", 0.8, "unknown")
        assert not engine._evaluate_condition(cond, "malware", 0.5, "unknown")
        assert not engine._evaluate_condition(cond, "phishing", 0.9, "unknown")

    def test_or_condition(self):
        engine = _fresh_engine()
        cond = "threat_type == 'known_malicious_ip' OR threat_type == 'c2_beacon'"
        assert engine._evaluate_condition(cond, "x", 0.5, "known_malicious_ip")
        assert engine._evaluate_condition(cond, "x", 0.5, "c2_beacon")
        assert not engine._evaluate_condition(cond, "x", 0.5, "port_scan")

    def test_threat_type_equality(self):
        engine = _fresh_engine()
        assert engine._evaluate_condition(
            "threat_type == 'c2_beacon'", "x", 0.5, "c2_beacon"
        )
        assert not engine._evaluate_condition(
            "threat_type == 'c2_beacon'", "x", 0.5, "port_scan"
        )

    def test_malformed_condition_returns_false(self):
        engine = _fresh_engine()
        assert not engine._evaluate_condition("totally invalid", "x", 0.5, "y")
        assert not engine._evaluate_condition("", "x", 0.5, "y")

    def test_complex_and_or_condition(self):
        engine = _fresh_engine()
        cond = "classification == 'phishing' AND confidence >= 0.7"
        assert engine._evaluate_condition(cond, "phishing", 0.8, "x")
        assert not engine._evaluate_condition(cond, "phishing", 0.6, "x")


#  IP Blocking 


class TestIPBlocking:
    def test_block_ip_r001_known_malicious(self):
        engine = _fresh_engine()
        events = engine.evaluate_threat(
            threat_event_id="t1",
            src_ip="185.220.101.1",
            classification="unknown",
            confidence=0.5,
            threat_type="known_malicious_ip",
        )
        # R001 fires: block_ip + capture_forensics + escalate_to_soc = 3 events
        assert len(events) >= 3
        actions = [e.action for e in events]
        assert "block_ip" in actions
        assert "capture_forensics" in actions
        assert "escalate_to_soc" in actions
        assert engine.is_ip_blocked("185.220.101.1")

    def test_block_ip_r001_c2_beacon(self):
        engine = _fresh_engine()
        events = engine.evaluate_threat(
            threat_event_id="t2",
            src_ip="91.215.85.42",
            classification="unknown",
            confidence=0.5,
            threat_type="c2_beacon",
        )
        assert len(events) >= 3
        assert engine.is_ip_blocked("91.215.85.42")

    def test_block_ip_r004_suspicious_download(self):
        engine = _fresh_engine()
        events = engine.evaluate_threat(
            threat_event_id="t3",
            src_ip="45.33.32.156",
            classification="unknown",
            confidence=0.6,
            threat_type="suspicious_download",
        )
        # R004 fires: block_ip + log_activity = 2 events
        assert len(events) >= 2
        actions = [e.action for e in events]
        assert "block_ip" in actions
        assert "log_activity" in actions

    def test_ip_not_blocked_below_threshold(self):
        engine = _fresh_engine()
        # Low confidence won't trigger R002 (needs >= 0.6)
        events = engine.evaluate_threat(
            threat_event_id="t4",
            src_ip="10.0.0.5",
            classification="malware",
            confidence=0.3,
            threat_type="unknown",
        )
        # No rule should fire with low confidence
        assert len(events) == 0
        assert not engine.is_ip_blocked("10.0.0.5")

    def test_blocked_ip_expiry(self):
        engine = _fresh_engine()
        # Manually block with short expiry
        engine._blocked_ips["test_ip"] = time.time() + 0.1  # 100ms
        assert engine.is_ip_blocked("test_ip")
        time.sleep(0.15)
        assert not engine.is_ip_blocked("test_ip")

    def test_get_blocked_ips(self):
        engine = _fresh_engine()
        engine.evaluate_threat(
            threat_event_id="t5",
            src_ip="1.2.3.4",
            classification="unknown",
            confidence=0.5,
            threat_type="known_malicious_ip",
        )
        blocked = engine.get_blocked_ips()
        assert len(blocked) >= 1
        assert blocked[0]["ip"] == "1.2.3.4"
        assert blocked[0]["remaining_seconds"] > 0


#  Device Quarantine 


class TestDeviceQuarantine:
    def test_quarantine_malware_r002(self):
        engine = _fresh_engine()
        events = engine.evaluate_threat(
            threat_event_id="t6",
            src_ip="10.0.0.50",
            classification="malware",
            confidence=0.8,
            threat_type="unknown",
        )
        # R002 fires: quarantine_device + capture_forensics + notify_ciso + escalate_to_soc = 4
        assert len(events) >= 4
        actions = [e.action for e in events]
        assert "quarantine_device" in actions
        assert "notify_ciso" in actions
        assert engine._quarantined_devices.get("10.0.0.50") is not None

    def test_quarantine_not_triggered_below_confidence(self):
        engine = _fresh_engine()
        events = engine.evaluate_threat(
            threat_event_id="t7",
            src_ip="10.0.0.50",
            classification="malware",
            confidence=0.5,  # R002 needs >= 0.6
            threat_type="unknown",
        )
        assert len(events) == 0
        assert "10.0.0.50" not in engine._quarantined_devices


#  Endpoint Isolation 


class TestEndpointIsolation:
    def test_isolate_exfiltration_r003(self):
        engine = _fresh_engine()
        events = engine.evaluate_threat(
            threat_event_id="t8",
            src_ip="10.0.0.99",
            classification="exfiltration",
            confidence=0.7,
            threat_type="unknown",
        )
        # R003 fires: isolate_endpoint + capture_forensics + notify_ciso = 3
        assert len(events) >= 3
        actions = [e.action for e in events]
        assert "isolate_endpoint" in actions
        assert engine._isolated_endpoints.get("10.0.0.99") is not None

    def test_isolate_not_triggered_below_threshold(self):
        engine = _fresh_engine()
        events = engine.evaluate_threat(
            threat_event_id="t9",
            src_ip="10.0.0.99",
            classification="exfiltration",
            confidence=0.4,  # R003 needs >= 0.5
            threat_type="unknown",
        )
        assert len(events) == 0


#  Phishing Response 


class TestPhishingResponse:
    def test_phishing_r005_high_confidence(self):
        engine = _fresh_engine()
        events = engine.evaluate_threat(
            threat_event_id="t10",
            src_ip="10.0.0.77",
            classification="phishing",
            confidence=0.8,
            threat_type="unknown",
        )
        # R005 fires: block_ip + reset_credentials + escalate_to_soc = 3
        assert len(events) >= 3
        actions = [e.action for e in events]
        assert "block_ip" in actions
        assert "reset_credentials" in actions
        assert "escalate_to_soc" in actions

    def test_phishing_r005_below_threshold(self):
        engine = _fresh_engine()
        events = engine.evaluate_threat(
            threat_event_id="t11",
            src_ip="10.0.0.77",
            classification="phishing",
            confidence=0.6,  # R005 needs >= 0.7
            threat_type="unknown",
        )
        assert len(events) == 0


#  Rollback 


class TestRollback:
    def test_rollback_block_ip(self):
        engine = _fresh_engine()
        events = engine.evaluate_threat(
            threat_event_id="t12",
            src_ip="5.5.5.5",
            classification="unknown",
            confidence=0.5,
            threat_type="known_malicious_ip",
        )
        block_event = next(e for e in events if e.action == "block_ip")
        assert engine.is_ip_blocked("5.5.5.5")
        result = engine.rollback_action(block_event.event_id)
        assert result["status"] == "ok"
        assert not engine.is_ip_blocked("5.5.5.5")
        assert block_event.status == ResponseStatus.ROLLED_BACK.value

    def test_rollback_quarantine(self):
        engine = _fresh_engine()
        events = engine.evaluate_threat(
            threat_event_id="t13",
            src_ip="6.6.6.6",
            classification="malware",
            confidence=0.8,
            threat_type="unknown",
        )
        q_event = next(e for e in events if e.action == "quarantine_device")
        assert "6.6.6.6" in engine._quarantined_devices
        result = engine.rollback_action(q_event.event_id)
        assert result["status"] == "ok"
        assert "6.6.6.6" not in engine._quarantined_devices

    def test_rollback_isolate(self):
        engine = _fresh_engine()
        events = engine.evaluate_threat(
            threat_event_id="t14",
            src_ip="7.7.7.7",
            classification="exfiltration",
            confidence=0.7,
            threat_type="unknown",
        )
        i_event = next(e for e in events if e.action == "isolate_endpoint")
        assert "7.7.7.7" in engine._isolated_endpoints
        result = engine.rollback_action(i_event.event_id)
        assert result["status"] == "ok"
        assert "7.7.7.7" not in engine._isolated_endpoints

    def test_rollback_nonexistent_event(self):
        engine = _fresh_engine()
        result = engine.rollback_action("resp_999999")
        assert "error" in result
        assert "not found" in result["error"]

    def test_rollback_non_rollbackable_action(self):
        engine = _fresh_engine()
        events = engine.evaluate_threat(
            threat_event_id="t15",
            src_ip="8.8.8.8",
            classification="unknown",
            confidence=0.5,
            threat_type="known_malicious_ip",
        )
        # escalate_to_soc has rollback_available=True by default
        # Test with a manually created non-rollbackable event
        non_rb = ResponseEvent(
            event_id="resp_nr_001",
            timestamp=time.time(),
            rule_id="R001",
            threat_event_id="t15",
            action="log_activity",
            target="8.8.8.8",
            status="completed",
            rollback_available=False,
        )
        engine._events.append(non_rb)
        result = engine.rollback_action("resp_nr_001")
        assert "error" in result
        assert "not available" in result["error"]


#  Cooldown 


class TestCooldown:
    def test_cooldown_prevents_rapid_fire(self):
        engine = _fresh_engine()
        # First evaluation triggers R001
        events1 = engine.evaluate_threat(
            threat_event_id="t16",
            src_ip="9.9.9.9",
            classification="unknown",
            confidence=0.5,
            threat_type="known_malicious_ip",
        )
        assert len(events1) >= 3

        # Second evaluation within cooldown should not trigger R001 again
        events2 = engine.evaluate_threat(
            threat_event_id="t17",
            src_ip="9.9.9.9",
            classification="unknown",
            confidence=0.5,
            threat_type="known_malicious_ip",
        )
        # R001 has 60s cooldown, so it shouldn't fire
        r001_events = [e for e in events2 if e.rule_id == "R001"]
        assert len(r001_events) == 0

    def test_cooldown_different_rules_independent(self):
        engine = _fresh_engine()
        # Trigger R001 (cooldown 60s) and R002 (cooldown 300s)
        engine.evaluate_threat(
            threat_event_id="t18",
            src_ip="10.0.0.1",
            classification="malware",
            confidence=0.8,
            threat_type="known_malicious_ip",
        )
        # Manually clear R002 cooldown but keep R001
        engine._cooldown_tracker.pop("R002", None)
        events = engine.evaluate_threat(
            threat_event_id="t19",
            src_ip="10.0.0.2",
            classification="malware",
            confidence=0.8,
            threat_type="known_malicious_ip",
        )
        # R001 should not fire (still in cooldown), but R002 should
        r001_events = [e for e in events if e.rule_id == "R001"]
        r002_events = [e for e in events if e.rule_id == "R002"]
        assert len(r001_events) == 0
        assert len(r002_events) >= 1

    def test_disabled_rule_skipped(self):
        engine = _fresh_engine()
        engine._rules["R001"].enabled = False
        events = engine.evaluate_threat(
            threat_event_id="t20",
            src_ip="11.0.0.1",
            classification="unknown",
            confidence=0.5,
            threat_type="known_malicious_ip",
        )
        r001_events = [e for e in events if e.rule_id == "R001"]
        assert len(r001_events) == 0
        # Re-enable
        engine._rules["R001"].enabled = True


#  Event Tracking 


class TestEventTracking:
    def test_events_recorded(self):
        engine = _fresh_engine()
        engine.evaluate_threat(
            threat_event_id="t21",
            src_ip="12.0.0.1",
            classification="unknown",
            confidence=0.5,
            threat_type="known_malicious_ip",
        )
        events = engine.get_response_events()
        assert len(events) >= 3

    def test_event_ids_unique(self):
        engine = _fresh_engine()
        engine.evaluate_threat(
            threat_event_id="t22",
            src_ip="13.0.0.1",
            classification="unknown",
            confidence=0.5,
            threat_type="known_malicious_ip",
        )
        engine.evaluate_threat(
            threat_event_id="t23",
            src_ip="14.0.0.1",
            classification="unknown",
            confidence=0.5,
            threat_type="known_malicious_ip",
        )
        events = engine.get_response_events()
        ids = [e["event_id"] for e in events]
        assert len(ids) == len(set(ids))

    def test_event_to_dict(self):
        engine = _fresh_engine()
        events = engine.evaluate_threat(
            threat_event_id="t24",
            src_ip="15.0.0.1",
            classification="unknown",
            confidence=0.5,
            threat_type="known_malicious_ip",
        )
        d = events[0].to_dict()
        assert "event_id" in d
        assert "timestamp" in d
        assert "time_human" in d
        assert "action" in d
        assert "target" in d
        assert "status" in d

    def test_event_status_completed(self):
        engine = _fresh_engine()
        events = engine.evaluate_threat(
            threat_event_id="t25",
            src_ip="16.0.0.1",
            classification="unknown",
            confidence=0.5,
            threat_type="known_malicious_ip",
        )
        for e in events:
            assert e.status == ResponseStatus.COMPLETED.value

    def test_get_response_events_limit(self):
        engine = _fresh_engine()
        # Use different threat types to trigger different rules (avoid cooldown)
        threat_types = [
            ("malware", 0.8, "unknown"),       # R002
            ("exfiltration", 0.7, "unknown"),   # R003
            ("phishing", 0.8, "unknown"),       # R005
        ]
        for i, (cls, conf, ttype) in enumerate(threat_types):
            engine.evaluate_threat(
                threat_event_id=f"t_limit_{i}",
                src_ip=f"10.0.{i}.1",
                classification=cls,
                confidence=conf,
                threat_type=ttype,
            )
        all_events = engine.get_response_events(limit=100)
        limited = engine.get_response_events(limit=3)
        assert len(all_events) >= 6
        assert len(limited) == 3


#  Stats 


class TestStats:
    def test_stats_initial(self):
        engine = _fresh_engine()
        stats = engine.get_stats()
        assert stats["total_responses"] == 0
        assert stats["blocked_ips"] == 0
        assert stats["quarantined_devices"] == 0
        assert stats["isolated_endpoints"] == 0
        assert stats["active_rules"] == 5
        assert stats["total_rules"] == 5

    def test_stats_after_blocking(self):
        engine = _fresh_engine()
        engine.evaluate_threat(
            threat_event_id="t26",
            src_ip="20.0.0.1",
            classification="unknown",
            confidence=0.5,
            threat_type="known_malicious_ip",
        )
        stats = engine.get_stats()
        assert stats["total_responses"] >= 3
        assert stats["blocked_ips"] >= 1
        assert "block_ip" in stats["actions_breakdown"]

    def test_stats_after_quarantine(self):
        engine = _fresh_engine()
        engine.evaluate_threat(
            threat_event_id="t27",
            src_ip="21.0.0.1",
            classification="malware",
            confidence=0.8,
            threat_type="unknown",
        )
        stats = engine.get_stats()
        assert stats["quarantined_devices"] >= 1
        assert "quarantine_device" in stats["actions_breakdown"]

    def test_stats_after_isolation(self):
        engine = _fresh_engine()
        engine.evaluate_threat(
            threat_event_id="t28",
            src_ip="22.0.0.1",
            classification="exfiltration",
            confidence=0.7,
            threat_type="unknown",
        )
        stats = engine.get_stats()
        assert stats["isolated_endpoints"] >= 1
        assert "isolate_endpoint" in stats["actions_breakdown"]


#  ResponseEvent Dataclass 


class TestResponseEvent:
    def test_to_dict_fields(self):
        e = ResponseEvent(
            event_id="resp_000001",
            timestamp=1700000000.0,
            rule_id="R001",
            threat_event_id="threat_001",
            action="block_ip",
            target="10.0.0.1",
            status="completed",
            result="IP blocked",
            executed_by="system",
            approved_by=None,
            rollback_available=True,
        )
        d = e.to_dict()
        assert d["event_id"] == "resp_000001"
        assert d["rule_id"] == "R001"
        assert d["action"] == "block_ip"
        assert d["target"] == "10.0.0.1"
        assert d["executed_by"] == "system"
        assert d["approved_by"] is None
        assert d["rollback_available"] is True

    def test_to_dict_time_human(self):
        e = ResponseEvent(
            event_id="resp_000002",
            timestamp=1700000000.0,
            rule_id="R001",
            threat_event_id="threat_002",
            action="block_ip",
            target="10.0.0.2",
            status="completed",
        )
        d = e.to_dict()
        assert "time_human" in d
        assert "UTC" in d["time_human"]


#  ResponseAction Enum 


class TestResponseAction:
    def test_action_values(self):
        assert ResponseAction.BLOCK_IP.value == "block_ip"
        assert ResponseAction.QUARANTINE_DEVICE.value == "quarantine_device"
        assert ResponseAction.ISOLATE_ENDPOINT.value == "isolate_endpoint"
        assert ResponseAction.RESET_CREDENTIALS.value == "reset_credentials"
        assert ResponseAction.ESCALATE_TO_SOC.value == "escalate_to_soc"
        assert ResponseAction.CAPTURE_FORENSICS.value == "capture_forensics"
        assert ResponseAction.NOTIFY_CISO.value == "notify_ciso"
        assert ResponseAction.LOG_ACTIVITY.value == "log_activity"

    def test_status_values(self):
        assert ResponseStatus.PENDING.value == "pending"
        assert ResponseStatus.EXECUTING.value == "executing"
        assert ResponseStatus.COMPLETED.value == "completed"
        assert ResponseStatus.FAILED.value == "failed"
        assert ResponseStatus.ROLLED_BACK.value == "rolled_back"


#  ResponseRule Dataclass 


class TestResponseRule:
    def test_rule_fields(self):
        r = ResponseRule(
            rule_id="TEST",
            name="Test Rule",
            condition="classification == 'test'",
            actions=["log_activity"],
            cooldown_seconds=10,
            enabled=True,
            auto_approve=False,
        )
        assert r.rule_id == "TEST"
        assert r.actions == ["log_activity"]
        assert r.cooldown_seconds == 10
        assert r.auto_approve is False


#  Singleton 


class TestSingleton:
    def test_singleton_exists(self):
        assert response_engine is not None
        assert isinstance(response_engine, AutomatedResponseEngine)

    def test_singleton_has_default_rules(self):
        stats = response_engine.get_stats()
        assert stats["total_rules"] >= 5


#  Edge Cases 


class TestEdgeCases:
    def test_empty_ip_address(self):
        engine = _fresh_engine()
        events = engine.evaluate_threat(
            threat_event_id="t_edge1",
            src_ip="",
            classification="unknown",
            confidence=0.5,
            threat_type="known_malicious_ip",
        )
        # Should still execute (no IP validation in engine)
        assert len(events) >= 1

    def test_multiple_rules_same_threat(self):
        engine = _fresh_engine()
        # Malware + known_malicious_ip should trigger R001 and R002
        events = engine.evaluate_threat(
            threat_event_id="t_multi",
            src_ip="30.0.0.1",
            classification="malware",
            confidence=0.8,
            threat_type="known_malicious_ip",
        )
        rule_ids = set(e.rule_id for e in events)
        assert "R001" in rule_ids
        assert "R002" in rule_ids

    def test_rollback_already_rolled_back(self):
        engine = _fresh_engine()
        events = engine.evaluate_threat(
            threat_event_id="t_rb",
            src_ip="31.0.0.1",
            classification="unknown",
            confidence=0.5,
            threat_type="known_malicious_ip",
        )
        block_event = next(e for e in events if e.action == "block_ip")
        engine.rollback_action(block_event.event_id)
        # Second rollback should still work (IP already removed)
        result = engine.rollback_action(block_event.event_id)
        assert result["status"] == "ok"

    def test_escalate_and_notify_actions_succeed(self):
        engine = _fresh_engine()
        events = engine.evaluate_threat(
            threat_event_id="t_en",
            src_ip="32.0.0.1",
            classification="malware",
            confidence=0.9,
            threat_type="unknown",
        )
        escalate = [e for e in events if e.action == "escalate_to_soc"]
        notify = [e for e in events if e.action == "notify_ciso"]
        assert len(escalate) >= 1
        assert len(notify) >= 1
        assert escalate[0].status == "completed"
        assert notify[0].status == "completed"

    def test_forensics_capture_action(self):
        engine = _fresh_engine()
        events = engine.evaluate_threat(
            threat_event_id="t_foren",
            src_ip="33.0.0.1",
            classification="unknown",
            confidence=0.5,
            threat_type="known_malicious_ip",
        )
        forensics = [e for e in events if e.action == "capture_forensics"]
        assert len(forensics) >= 1
        assert forensics[0].status == "completed"
        assert "Forensic capture" in forensics[0].result


#  Integration: Full Threat Lifecycle 


class TestFullThreatLifecycle:
    def test_full_lifecycle_block_rollback_stats(self):
        engine = _fresh_engine()

        # 1. Threat detected — auto-block
        events = engine.evaluate_threat(
            threat_event_id="lifecycle_1",
            src_ip="100.0.0.1",
            classification="unknown",
            confidence=0.5,
            threat_type="known_malicious_ip",
        )
        assert len(events) >= 3
        assert engine.is_ip_blocked("100.0.0.1")

        # 2. Check stats
        stats = engine.get_stats()
        assert stats["blocked_ips"] >= 1
        assert stats["total_responses"] >= 3

        # 3. Analyst decides to rollback
        block_event = next(e for e in events if e.action == "block_ip")
        result = engine.rollback_action(block_event.event_id)
        assert result["status"] == "ok"
        assert not engine.is_ip_blocked("100.0.0.1")

        # 4. Stats reflect rollback
        stats2 = engine.get_stats()
        assert stats2["blocked_ips"] == 0

    def test_full_lifecycle_quarantine_isolate_rollback(self):
        engine = _fresh_engine()

        # 1. Malware detected — quarantine + isolate
        events1 = engine.evaluate_threat(
            threat_event_id="lifecycle_2a",
            src_ip="100.0.0.2",
            classification="malware",
            confidence=0.8,
            threat_type="unknown",
        )
        q_events = [e for e in events1 if e.action == "quarantine_device"]
        assert len(q_events) >= 1

        # 2. Exfiltration detected — isolate
        events2 = engine.evaluate_threat(
            threat_event_id="lifecycle_2b",
            src_ip="100.0.0.2",
            classification="exfiltration",
            confidence=0.7,
            threat_type="unknown",
        )
        i_events = [e for e in events2 if e.action == "isolate_endpoint"]
        assert len(i_events) >= 1

        # 3. Rollback quarantine
        engine.rollback_action(q_events[0].event_id)
        assert "100.0.0.2" not in engine._quarantined_devices

        # 4. Rollback isolation
        engine.rollback_action(i_events[0].event_id)
        assert "100.0.0.2" not in engine._isolated_endpoints

    def test_multiple_threats_different_ips(self):
        engine = _fresh_engine()
        # Clear cooldowns and use fresh rule evaluations
        engine._cooldown_tracker.clear()
        # Manually block 5 different IPs via _block_ip
        for i in range(5):
            ip = f"10.0.{i}.1"
            engine._block_ip(ip)

        blocked = engine.get_blocked_ips()
        blocked_ips = {b["ip"] for b in blocked}
        for i in range(5):
            assert f"10.0.{i}.1" in blocked_ips

        stats = engine.get_stats()
        assert stats["blocked_ips"] == 5
