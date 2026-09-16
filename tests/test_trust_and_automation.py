"""Tests for trust engine, automation engine, and AI reporter."""

import sys
sys.path.insert(0, '.')

from src.trust.trust_engine import AnalystTrustEngine, ConfidenceBreakdown, ExplanationAuditLog
from src.automation.automation_engine import AutomationEngine, TriggerType, ContainmentAction
from src.automation.ai_reporter import GenerativeAIReporter
from src.automation.audit_evidence import AuditEvidencePackage


class TestConfidenceBreakdown:
    """Test the per-alert confidence breakdown."""

    def setup_method(self):
        self.cb = ConfidenceBreakdown()

    def test_empty_breakdown(self):
        d = self.cb.to_dict()
        assert d["models"] == []

    def test_add_model(self):
        self.cb.add_model("isolation_forest", 0.8, 0.9, 0.2, 0.144)
        self.cb.add_model("autoencoder", 0.6, 0.8, 0.15, 0.072)
        self.cb.set_ensemble(0.85, 0.9)
        d = self.cb.to_dict()
        assert len(d["models"]) == 2
        assert d["ensemble"]["confidence"] == 0.85
        assert d["ensemble"]["agreement"] == 0.9
        assert d["summary"]["total_models"] == 2

    def test_trust_indicators_high_agreement(self):
        self.cb.add_model("isolation_forest", 0.8, 0.9, 0.2, 0.144)
        self.cb.add_model("autoencoder", 0.75, 0.85, 0.15, 0.096)
        self.cb.set_ensemble(0.85, 0.9)
        indicators = self.cb.get_trust_indicators()
        assert any("High" in i["label"] for i in indicators)

    def test_trust_indicators_low_agreement(self):
        self.cb.add_model("isolation_forest", 0.9, 0.9, 0.2, 0.162)
        self.cb.add_model("autoencoder", 0.1, 0.8, 0.15, 0.012)
        self.cb.set_ensemble(0.5, 0.3)
        indicators = self.cb.get_trust_indicators()
        assert any("Low" in i["label"] or "Moderate" in i["label"] for i in indicators)

    def test_anomaly_detector_triggered(self):
        self.cb.add_model("isolation_forest", 0.8, 0.9, 0.2, 0.144, is_anomaly=True)
        self.cb.add_model("autoencoder", 0.6, 0.8, 0.15, 0.072, is_anomaly=True)
        self.cb.set_ensemble(0.85, 0.9)
        indicators = self.cb.get_trust_indicators()
        assert any("ML Anomaly" in i["label"] for i in indicators)

    def test_score_spread_warning(self):
        self.cb.add_model("isolation_forest", 0.95, 0.9, 0.2, 0.171)
        self.cb.add_model("autoencoder", 0.05, 0.8, 0.15, 0.006)
        self.cb.set_ensemble(0.5, 0.3)
        indicators = self.cb.get_trust_indicators()
        assert any("Divergent" in i.get("label", "") for i in indicators)


class TestExplanationAuditLog:
    """Test the explanation audit log."""

    def setup_method(self):
        self.log = ExplanationAuditLog(max_entries=100)

    def test_record_and_retrieve(self):
        self.log.record("alert-1", 8.5, "escalate", "High severity", ["base_severity"], 0.9, 0.85, {"if": 0.8})
        entries = self.log.get_recent(10)
        assert len(entries) == 1
        assert entries[0]["alert_id"] == "alert-1"

    def test_record_feedback(self):
        self.log.record("alert-1", 8.5, "escalate", "High severity", ["base_severity"], 0.9, 0.85, {})
        self.log.record_feedback("alert-1", True)
        entries = self.log.get_recent(10)
        assert entries[0]["analyst_feedback"] is True

    def test_quality_metrics(self):
        self.log.record("alert-1", 8.5, "escalate", "High", ["base"], 0.9, 0.85, {})
        self.log.record("alert-2", 3.0, "monitor", "Low", ["conf"], 0.5, 0.6, {})
        self.log.record_feedback("alert-1", True)  # TP matches high score
        self.log.record_feedback("alert-2", False)  # FP matches low score
        q = self.log.get_quality_metrics()
        assert q["total"] == 2
        assert q["responded"] == 2
        assert q["agreement_rate"] == 1.0  # both agreed

    def test_max_entries(self):
        log = ExplanationAuditLog(max_entries=5)
        for i in range(10):
            log.record(f"alert-{i}", 5.0, "investigate", "Test", [], 0.5, 0.5, {})
        assert len(log.get_recent(100)) == 5


class TestAnalystTrustEngine:
    """Test the trust engine orchestrator."""

    def setup_method(self):
        self.engine = AnalystTrustEngine()

    def test_initial_trust_score(self):
        score = self.engine.compute_trust_score()
        assert 0 <= score <= 100

    def test_trust_summary(self):
        summary = self.engine.get_trust_summary()
        assert "trust_score" in summary
        assert "trust_level" in summary

    def test_feedback_processing(self):
        result = self.engine.process_feedback("alert-1", True, 8.5)
        assert "agreed" in result
        assert "trust_score" in result
        assert "consecutive_agreements" in result or "consecutive_disagreements" in result

    def test_consecutive_agreements(self):
        # Score > 5.0 = threat, TP = true -> agreed
        self.engine.process_feedback("a1", True, 8.0)
        self.engine.process_feedback("a2", True, 7.0)
        summary = self.engine.get_trust_summary()
        assert summary["consecutive_agreements"] == 2

    def test_consecutive_disagreements(self):
        # Score > 5.0 = threat, FP = false -> disagreed
        self.engine.process_feedback("a1", False, 8.0)
        self.engine.process_feedback("a2", False, 7.0)
        summary = self.engine.get_trust_summary()
        assert summary["consecutive_disagreements"] == 2

    def test_build_confidence_breakdown(self):
        model_scores = {
            "isolation_forest": {"score": 0.8, "confidence": 0.9, "weight": 0.2, "contribution": 0.144},
            "autoencoder": {"score": 0.6, "confidence": 0.8, "weight": 0.15, "contribution": 0.072},
        }
        cb = self.engine.build_confidence_breakdown(model_scores, 0.85, 0.9)
        d = cb.to_dict()
        assert len(d["models"]) == 2

    def test_how_it_works(self):
        hw = self.engine.get_explanation_confidence_panel()
        assert "how_it_works" in hw
        assert len(hw["how_it_works"]) == 5


class TestAutomationEngine:
    """Test the automation engine."""

    def setup_method(self):
        self.engine = AutomationEngine()

    def test_default_rules(self):
        rules = self.engine.get_rules()
        assert len(rules) == 8
        assert all(r["enabled"] for r in rules)

    def test_ransomware_trigger(self):
        events = self.engine.evaluate(
            "alert-1",
            {"source_ip": "10.0.5.32", "mitre_technique": "T1486", "threat_intel_match": True},
            8.5, "escalate",
            {"ip_reputation": 0.8, "correlation_score": 0.7},
            {},
        )
        assert len(events) > 0
        assert any("isolate" in str(e.action.value) for e in events)

    def test_credential_dump_trigger(self):
        events = self.engine.evaluate(
            "alert-2",
            {"source_ip": "10.0.1.10", "mitre_technique": "T1003", "threat_intel_match": True},
            8.0, "escalate",
            {"ip_reputation": 0.5, "correlation_score": 0.3},
            {},
        )
        assert len(events) > 0

    def test_malicious_ip_trigger(self):
        events = self.engine.evaluate(
            "alert-3",
            {"source_ip": "203.0.113.45", "mitre_technique": "", "threat_intel_match": False},
            6.0, "investigate",
            {"ip_reputation": 0.8, "correlation_score": 0.2},
            {},
        )
        assert len(events) > 0

    def test_no_trigger_low_score(self):
        events = self.engine.evaluate(
            "alert-4",
            {"source_ip": "10.0.0.1", "mitre_technique": "", "threat_intel_match": False},
            1.0, "monitor",
            {"ip_reputation": 0.2, "correlation_score": 0.0},
            {},
        )
        assert len(events) == 0

    def test_cooldown(self):
        self.engine.evaluate(
            "alert-5",
            {"source_ip": "10.0.5.32", "mitre_technique": "T1486", "threat_intel_match": True},
            8.5, "escalate",
            {"ip_reputation": 0.8, "correlation_score": 0.7},
            {},
        )
        # Second call should be on cooldown
        events2 = self.engine.evaluate(
            "alert-5",
            {"source_ip": "10.0.5.32", "mitre_technique": "T1486", "threat_intel_match": True},
            8.5, "escalate",
            {"ip_reputation": 0.8, "correlation_score": 0.7},
            {},
        )
        assert len(events2) == 0  # on cooldown

    def test_metrics(self):
        self.engine.evaluate(
            "alert-6",
            {"source_ip": "10.0.5.32", "mitre_technique": "T1486", "threat_intel_match": True},
            8.5, "escalate",
            {"ip_reputation": 0.8, "correlation_score": 0.7},
            {},
        )
        m = self.engine.get_metrics()
        assert m["total_events"] > 0
        assert m["total_time_saved_minutes"] > 0
        assert m["estimated_cost_saved"] > 0

    def test_events_log(self):
        self.engine.evaluate(
            "alert-7",
            {"source_ip": "10.0.5.32", "mitre_technique": "T1486", "threat_intel_match": True},
            8.5, "escalate",
            {"ip_reputation": 0.8, "correlation_score": 0.7},
            {},
        )
        events = self.engine.get_events()
        assert len(events) > 0
        assert "event_id" in events[0]


class TestGenerativeAIReporter:
    """Test the AI report generator."""

    def setup_method(self):
        self.reporter = GenerativeAIReporter()
        self.data = {
            "triage": {"total_received": 1000, "after_filter": 650, "actions": {"escalate": 5, "investigate": 30, "monitor": 25}},
            "automation": {"total_events": 20, "total_time_saved_hours": 8.5, "estimated_cost_saved": 722.5, "success_rate": 0.95, "active_rules": 8},
            "trust": {"trust_score": 72, "recent_agreement_rate": 0.85, "total_feedback": 50, "explanation_quality": {"quality_score": 0.8}},
            "feedback": {"total_feedback": 50, "true_positives": 40, "false_positives": 10},
        }

    def test_executive_briefing(self):
        briefing = self.reporter.generate_executive_briefing(self.data)
        assert briefing["title"] == "AI-Powered SOC Triage — Executive Briefing"
        assert "narrative" in briefing
        assert "key_findings" in briefing
        assert "recommendations" in briefing
        assert "roi_summary" in briefing

    def test_narrative_content(self):
        briefing = self.reporter.generate_executive_briefing(self.data)
        narrative = briefing["narrative"]
        assert "1,000" in narrative  # total alerts
        assert "650" in narrative or "35%" in narrative  # filtered

    def test_findings(self):
        briefing = self.reporter.generate_executive_briefing(self.data)
        assert len(briefing["key_findings"]) >= 1

    def test_recommendations(self):
        briefing = self.reporter.generate_executive_briefing(self.data)
        assert len(briefing["recommendations"]) >= 1
        assert all("priority" in r for r in briefing["recommendations"])

    def test_roi_summary(self):
        briefing = self.reporter.generate_executive_briefing(self.data)
        roi = briefing["roi_summary"]
        assert roi["batch_time_saved_hours"] > 0
        assert roi["annualized_cost_saved_usd"] > 0

    def test_markdown_report(self):
        briefing = self.reporter.generate_executive_briefing(self.data)
        md = self.reporter.generate_markdown_report(briefing)
        assert "# AI-Powered SOC Triage" in md
        assert "## Executive Summary" in md
        assert "## ROI Summary" in md

    def test_empty_data(self):
        briefing = self.reporter.generate_executive_briefing({})
        assert briefing["narrative"]  # should have some text


class TestAuditEvidencePackage:
    """Test the audit evidence package generator."""

    def setup_method(self):
        self.evidence = AuditEvidencePackage()
        self.data = {
            "triage": {"total_received": 500, "after_filter": 350, "actions": {"escalate": 3, "investigate": 20}},
            "automation": {"total_events": 10, "total_time_saved_minutes": 120, "estimated_cost_saved": 170, "success_rate": 1.0, "active_rules": 8},
            "trust": {"trust_score": 65, "trust_level": "moderate", "recent_agreement_rate": 0.8, "total_feedback": 30, "explanation_quality": {"quality_score": 0.7}},
            "feedback": {"total_feedback": 30, "true_positives": 24, "false_positives": 6},
        }

    def test_package_generation(self):
        pkg = self.evidence.generate_evidence_package(self.data)
        assert "package_id" in pkg
        assert "integrity_hash" in pkg
        assert len(pkg["integrity_hash"]) == 64  # SHA-256

    def test_evidence_sections(self):
        pkg = self.evidence.generate_evidence_package(self.data)
        sections = pkg["evidence_sections"]
        assert "false_positive_reduction" in sections
        assert "time_savings" in sections
        assert "ai_decision_audit" in sections
        assert "automation_effectiveness" in sections
        assert "compliance_mapping" in sections

    def test_fp_reduction_evidence(self):
        pkg = self.evidence.generate_evidence_package(self.data)
        fp = pkg["evidence_sections"]["false_positive_reduction"]
        assert fp["metrics"]["total_alerts_received"] == 500
        assert fp["metrics"]["suppression_rate"] > 0
        assert "comparison" in fp

    def test_time_savings_evidence(self):
        pkg = self.evidence.generate_evidence_package(self.data)
        ts = pkg["evidence_sections"]["time_savings"]
        assert ts["metrics"]["total_time_saved_minutes"] > 0
        assert ts["annualized_projection"]["annual_cost_saved_usd"] > 0

    def test_compliance_mapping(self):
        pkg = self.evidence.generate_evidence_package(self.data)
        cm = pkg["evidence_sections"]["compliance_mapping"]
        assert "SOC_2" in cm["frameworks"]
        assert "NIST_CSF" in cm["frameworks"]
        assert "ISO_27001" in cm["frameworks"]

    def test_summary(self):
        pkg = self.evidence.generate_evidence_package(self.data)
        assert "headline" in pkg["summary"]
        assert "key_numbers" in pkg["summary"]

    def test_integrity_hash_unique(self):
        pkg1 = self.evidence.generate_evidence_package(self.data)
        pkg2 = self.evidence.generate_evidence_package(self.data)
        assert pkg1["integrity_hash"] != pkg2["integrity_hash"]

    def test_evidence_log(self):
        self.evidence.generate_evidence_package(self.data)
        log = self.evidence.get_evidence_log()
        assert len(log) == 1


def run_trust_tests():
    """Run all trust and automation tests."""
    tests = [
        ("ConfidenceBreakdown", TestConfidenceBreakdown()),
        ("ExplanationAuditLog", TestExplanationAuditLog()),
        ("AnalystTrustEngine", TestAnalystTrustEngine()),
        ("AutomationEngine", TestAutomationEngine()),
        ("GenerativeAIReporter", TestGenerativeAIReporter()),
        ("AuditEvidencePackage", TestAuditEvidencePackage()),
    ]

    passed = 0
    failed = 0
    errors = []

    for name, test_obj in tests:
        print(f"\n  --- {name} ---")
        for method_name in dir(test_obj):
            if method_name.startswith("test_"):
                test_obj.setup_method()
                try:
                    getattr(test_obj, method_name)()
                    passed += 1
                    print(f"     {method_name}")
                except Exception as e:
                    failed += 1
                    errors.append((f"{name}.{method_name}", str(e)))
                    print(f"     {method_name}: {e}")

    return passed, failed, errors


if __name__ == "__main__":
    print("=== Trust & Automation Tests ===")
    passed, failed, errors = run_trust_tests()
    print(f"\nResults: {passed} passed, {failed} failed")
    if errors:
        print("\nFailed tests:")
        for name, err in errors:
            print(f"  {name}: {err}")
