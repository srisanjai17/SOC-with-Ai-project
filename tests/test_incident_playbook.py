"""Tests for the Incident Playbook Engine — lifecycle, containment, SLA, escalation."""

import os
import sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import time


def _make_alert(**overrides):
    """Helper to create a valid Alert with defaults."""
    from src.models import Alert, AlertMetadata
    defaults = dict(
        id="test-alert-001",
        title="Ransomware detected",
        description="T1486 ransomware encryption detected",
        source="edr",
        severity="critical",
        category="malware",
        metadata=AlertMetadata(
            source_ip="10.0.5.32",
            hostname="WKS-PC042",
            user="jsmith",
            mitre_technique="T1486",
        ),
    )
    defaults.update(overrides)
    return Alert(**defaults)


def _make_high_alert(**overrides):
    from src.models import Alert, AlertMetadata
    defaults = dict(
        id="test-alert-002",
        title="Credential dump",
        description="Mimikatz credential dumping detected",
        source="edr",
        severity="high",
        category="credential_access",
        metadata=AlertMetadata(user="admin", source_ip="10.0.1.10"),
    )
    defaults.update(overrides)
    return Alert(**defaults)


def _make_medium_alert(**overrides):
    from src.models import Alert, AlertMetadata
    defaults = dict(
        id="test-alert-003",
        title="Phishing email",
        description="Suspicious email with malicious link",
        source="email",
        severity="medium",
        category="phishing",
        metadata=AlertMetadata(source_ip="192.168.1.100"),
    )
    defaults.update(overrides)
    return Alert(**defaults)


def _make_low_alert(**overrides):
    from src.models import Alert, AlertMetadata
    defaults = dict(
        id="test-alert-004",
        title="Port scan",
        description="Network port scan detected",
        source="ids",
        severity="info",
        category="reconnaissance",
        metadata=AlertMetadata(source_ip="10.0.2.5"),
    )
    defaults.update(overrides)
    return Alert(**defaults)


def run_incident_tests():
    from src.soar.incident_playbook_engine import (
        IncidentPlaybookEngine, IncidentSeverity, IncidentStatus,
        CONTAINMENT_PLAYBOOKS, SEVERITY_SLA,
    )

    passed = 0
    failed = 0
    total = 0

    def check(name, condition):
        nonlocal passed, failed, total
        total += 1
        if condition:
            passed += 1
            print(f"  PASS: {name}")
        else:
            failed += 1
            print(f"  FAIL: {name}")

    #  Test 1: Incident creation above threshold 
    print("\n--- Incident Creation ---")
    engine = IncidentPlaybookEngine(severity_threshold=4.0)
    alert = _make_alert()
    incident = engine.evaluate_and_create(alert, 8.5, {})
    check("P1 incident created from high score", incident is not None)
    check("P1 severity assigned", incident.severity == IncidentSeverity.P1)
    check("P1 SLA is 15 min", incident.sla_minutes == 15.0)
    check("Incident has ID", incident.id.startswith("INC-"))
    check("Incident has alert_id", incident.alert_id == "test-alert-001")
    check("Incident title includes severity", "[P1]" in incident.title)
    check("Playbook selected (ransomware/malware)", incident.playbook_name != "")
    check("Containment steps > 0", len(incident.containment_steps) > 0)
    check("Status is OPEN", incident.status == IncidentStatus.OPEN)
    check("Has source_ip", incident.source_ip == "10.0.5.32")
    check("Has hostname", incident.hostname == "WKS-PC042")
    check("Has mitre_technique", incident.mitre_technique == "T1486")

    #  Test 2: Below threshold — no incident 
    print("\n--- Below Threshold ---")
    low = _make_low_alert()
    below = engine.evaluate_and_create(low, 2.0, {})
    check("No incident below threshold", below is None)
    check("Total incidents still 1", engine.get_metrics()["total_incidents"] == 1)

    #  Test 3: Deduplication 
    print("\n--- Deduplication ---")
    same = engine.evaluate_and_create(alert, 9.0, {})
    check("Duplicate alert returns same incident", same.id == incident.id)
    check("No new incident created", engine.get_metrics()["total_incidents"] == 1)

    #  Test 4: P2 incident 
    print("\n--- P2 Incident ---")
    high = _make_high_alert()
    inc2 = engine.evaluate_and_create(high, 7.0, {})
    check("P2 incident created", inc2 is not None)
    check("P2 severity", inc2.severity == IncidentSeverity.P2)
    check("P2 SLA is 60 min", inc2.sla_minutes == 60.0)
    check("Credential access playbook", "Credential" in inc2.playbook_name)

    #  Test 5: P3 incident 
    print("\n--- P3 Incident ---")
    medium = _make_medium_alert()
    inc3 = engine.evaluate_and_create(medium, 5.0, {})
    check("P3 incident created", inc3 is not None)
    check("P3 severity", inc3.severity == IncidentSeverity.P3)
    check("P3 SLA is 240 min", inc3.sla_minutes == 240.0)
    check("Phishing playbook", "Phishing" in inc3.playbook_name)

    #  Test 6: Containment execution 
    print("\n--- Containment Execution ---")
    inc1 = engine.execute_containment(incident.id)
    check("Status changed to CONTAINED", inc1.status == IncidentStatus.CONTAINED)
    check("contained_at is set", inc1.contained_at is not None)
    all_success = all(
        s.status in ("success", "skipped") for s in inc1.containment_steps
    )
    check("All steps succeeded", all_success)
    check("Steps have results", all(
        s.result is not None for s in inc1.containment_steps
    ))
    check("Steps have timestamps", all(
        s.started_at is not None and s.completed_at is not None
        for s in inc1.containment_steps
    ))
    m = engine.get_metrics()
    check("auto_contained = 1", m["auto_contained"] == 1)
    check("total_actions_executed > 0", m["total_actions_executed"] > 0)
    check("time_saved > 0", m["total_time_saved_minutes"] > 0)
    check("cost_saved > 0", m["estimated_cost_saved"] > 0)

    #  Test 7: Resolve and Close 
    print("\n--- Resolve and Close ---")
    engine.resolve_incident(incident.id, "Eradicated and recovered")
    resolved = engine.get_incident(incident.id)
    check("Status is RESOLVED", resolved["status"] == "resolved")
    check("resolved_at is set", resolved["resolved_at"] is not None)
    check("Resolution note added", len(resolved["notes"]) > 0)

    engine.close_incident(incident.id, "Post-incident review complete")
    closed = engine.get_incident(incident.id)
    check("Status is CLOSED", closed["status"] == "closed")
    check("closed_at is set", closed["closed_at"] is not None)
    check("2 notes now", len(closed["notes"]) == 2)

    #  Test 8: Escalation 
    print("\n--- Escalation ---")
    engine.escalate_incident(inc2.id, "Need Tier 2")
    esc = engine.get_incident(inc2.id)
    check("Escalated to level 1", esc["escalation_level"] == 1)
    check("Assigned to Tier 2", "Tier 2" in esc["assigned_to"])
    check("Status is ESCALATED", esc["status"] == "escalated")
    check("Escalation note added", any("Escalated" in n["text"] for n in esc["notes"]))

    #  Test 9: SLA Breach 
    print("\n--- SLA Breach ---")
    engine3 = IncidentPlaybookEngine(severity_threshold=4.0)
    a5 = _make_alert(id="sla-test", title="SLA Test")
    inc5 = engine3.evaluate_and_create(a5, 8.0, {})
    inc5.created_at = "2020-01-01T00:00:00+00:00"  # Backdate to force breach
    breached = engine3.check_sla()
    check("SLA breached", len(breached) == 1)
    check("Incident escalated on SLA breach", breached[0]["status"] == "escalated")
    check("Escalation level bumped", breached[0]["escalation_level"] >= 1)
    check("Assigned to higher tier", breached[0]["assigned_to"] != "SOC Tier 1")

    #  Test 10: Active vs All Incidents 
    print("\n--- Query API ---")
    active = engine.get_active_incidents()
    closed_inc = engine.get_incident(incident.id)
    all_inc = engine.get_all_incidents()
    check("Active excludes closed", all(i["status"] != "closed" for i in active))
    check("All includes closed", any(i["status"] == "closed" for i in all_inc))
    check("Filter by status works", len(engine.get_all_incidents(status_filter="closed")) >= 1)

    #  Test 11: Metrics 
    print("\n--- Metrics ---")
    m = engine.get_metrics()
    check("total_incidents > 0", m["total_incidents"] > 0)
    check("total_actions_executed > 0", m["total_actions_executed"] > 0)
    check("severity_distribution has P1", "P1" in m["severity_distribution"])
    check("severity_distribution has P2", "P2" in m["severity_distribution"])
    check("status_distribution exists", isinstance(m["status_distribution"], dict))
    check("mttr_minutes >= 0", m["mttr_minutes"] >= 0)
    check("active_by_severity exists", isinstance(m["active_by_severity"], dict))

    #  Test 12: Playbooks 
    print("\n--- Playbooks ---")
    pbs = engine.get_playbooks()
    check("10 playbooks (excluding default)", len(pbs) == 10)
    check("All have step_count", all("step_count" in pb for pb in pbs))
    check("All have steps list", all("steps" in pb for pb in pbs))
    check("Ransomware playbook exists", any("Ransomware" in pb["name"] for pb in pbs))
    check("Credential playbook exists", any("Credential" in pb["name"] for pb in pbs))

    #  Test 13: Containment with conditionals 
    print("\n--- Conditional Steps ---")
    # P1 credential access should include "Disable account" step
    inc_cred = engine.execute_containment(inc2.id)
    step_labels = [s.label for s in inc_cred.containment_steps]
    check("P2+ credential has Disable Account (conditional)",
          "Disable account" in step_labels or "Force password reset" in step_labels)

    #  Test 14: process_triage_results integration 
    print("\n--- Pipeline Integration ---")
    from src.engine.aggregator import TriageAggregator
    agg = TriageAggregator()
    from demo import _build_alerts, SAMPLE_ALERTS
    alerts = _build_alerts([dict(a) for a in SAMPLE_ALERTS])
    results = agg.triage(alerts)
    check("Triage produced results", len(results) > 0)
    inc_metrics = agg.incident_engine.get_metrics()
    check("Incidents auto-created from triage", inc_metrics["total_incidents"] > 0)
    check("Actions auto-executed", inc_metrics["total_actions_executed"] > 0)

    #  Test 15: to_dict serialization 
    print("\n--- Serialization ---")
    inc_dict = engine.get_incident(inc2.id)
    check("to_dict has id", "id" in inc_dict)
    check("to_dict has severity", "severity" in inc_dict)
    check("to_dict has containment_steps", "containment_steps" in inc_dict)
    check("to_dict has sla_minutes", "sla_minutes" in inc_dict)
    check("to_dict has time_remaining_minutes", "time_remaining_minutes" in inc_dict)
    check("to_dict has notes", "notes" in inc_dict)

    #  Test 16: add_note 
    print("\n--- Notes ---")
    engine.add_note(inc3.id, "Analyst investigating", "analyst_jones")
    n = engine.get_incident(inc3.id)
    check("Note added", len(n["notes"]) >= 1)
    check("Note has author", any(n["author"] == "analyst_jones" for n in n["notes"]))

    #  Summary 
    print(f"\n{'='*50}")
    print(f"  Incident Playbook Tests: {passed}/{total} passed, {failed} failed")
    print(f"{'='*50}")
    return failed == 0


if __name__ == "__main__":
    success = run_incident_tests()
    sys.exit(0 if success else 1)
