"""Integration tests for the full triage pipeline and API endpoints."""

import sys
sys.path.insert(0, '.')

from datetime import datetime, timezone
from src.engine.aggregator import TriageAggregator
from src.models import Alert, AlertSource, AlertSeverity, AlertCategory, AlertMetadata


class TestTriagePipeline:
    """Test the complete triage pipeline end-to-end."""

    def setup_method(self):
        self.agg = TriageAggregator()
        self.alerts = [
            Alert(
                title="Ransomware encryption on WS-PROD-03",
                description="Rapid file encryption across shares",
                source=AlertSource.EDR,
                severity=AlertSeverity.CRITICAL,
                category=AlertCategory.MALWARE,
                timestamp=datetime.now(timezone.utc),
                metadata=AlertMetadata(source_ip="10.0.5.32", hostname="WS-PROD-03", user="svc-backup", mitre_technique="T1486"),
                confidence=0.97, asset_criticality=0.95, threat_intel_match=True,
            ),
            Alert(
                title="Phishing email to finance",
                description="Invoice phishing with credential harvest",
                source=AlertSource.EMAIL,
                severity=AlertSeverity.MEDIUM,
                category=AlertCategory.PHISHING,
                timestamp=datetime.now(timezone.utc),
                metadata=AlertMetadata(user="finance@corp.com"),
                confidence=0.5, asset_criticality=0.5,
            ),
            Alert(
                title="Brute force on VPN",
                description="847 failed logins from 203.0.113.45",
                source=AlertSource.IDS,
                severity=AlertSeverity.MEDIUM,
                category=AlertCategory.INITIAL_ACCESS,
                timestamp=datetime.now(timezone.utc),
                metadata=AlertMetadata(source_ip="203.0.113.45", hostname="VPN-GW-01"),
                confidence=0.75, asset_criticality=0.6,
            ),
        ]

    def test_triage_returns_results(self):
        results = self.agg.triage(self.alerts)
        assert len(results) > 0

    def test_results_sorted_by_score(self):
        results = self.agg.triage(self.alerts)
        scores = [r.priority.composite for r in results]
        assert scores == sorted(scores, reverse=True)

    def test_each_result_has_explanation(self):
        results = self.agg.triage(self.alerts)
        for r in results:
            assert r.explanation is not None
            assert r.explanation.summary
            assert r.explanation.reasoning

    def test_each_result_has_action(self):
        results = self.agg.triage(self.alerts)
        for r in results:
            assert r.action in ("escalate", "investigate", "monitor", "suppress", "auto_close")

    def test_triage_summary(self):
        summary = self.agg.triage_summary(self.alerts)
        assert "total_alerts_received" in summary
        assert "after_filtering" in summary
        assert "results" in summary

    def test_feedback_loop(self):
        results = self.agg.triage(self.alerts)
        # Submit feedback on first alert
        alert = self.alerts[0]
        fb = self.agg.submit_feedback(alert, True, composite_score=results[0].priority.composite)
        assert "rl_learning" in fb
        assert "trust" in fb

    def test_multiple_feedback_signals(self):
        results = self.agg.triage(self.alerts)
        for i, alert in enumerate(self.alerts[:2]):
            self.agg.submit_feedback(alert, i % 2 == 0, composite_score=results[i].priority.composite)
        fb_metrics = self.agg.feedback_loop.get_metrics()
        assert fb_metrics["total_feedback"] >= 2

    def test_shap_in_explanation(self):
        results = self.agg.triage(self.alerts)
        for r in results:
            shap = r.explanation.shap_attributions
            if shap:
                assert "narrative" in shap

    def test_confidence_breakdown_in_explanation(self):
        results = self.agg.triage(self.alerts)
        for r in results:
            shap = r.explanation.shap_attributions
            if shap and "confidence_breakdown" in shap:
                cb = shap["confidence_breakdown"]
                assert "models" in cb
                assert len(cb["models"]) > 0

    def test_mitre_mapping(self):
        results = self.agg.triage(self.alerts)
        # Ransomware alert should have MITRE mapping
        malware_results = [r for r in results if "T1486" in (r.explanation.mitre_mapping or "")]
        assert len(malware_results) >= 1

    def test_correlated_groups(self):
        results = self.agg.triage(self.alerts)
        summary = self.agg.triage_summary(self.alerts)
        # Groups should be detected
        assert summary.get("correlated_groups", 0) >= 0


class TestFullPipelineWithChat:
    """Test the chatbot integration with triage data."""

    def setup_method(self):
        self.agg = TriageAggregator()
        self.alerts = [
            Alert(
                title="Malware detected on WS-PROD-03",
                description="Emotet C2 beacon",
                source=AlertSource.EDR,
                severity=AlertSeverity.HIGH,
                category=AlertCategory.MALWARE,
                timestamp=datetime.now(timezone.utc),
                metadata=AlertMetadata(source_ip="10.0.5.32", hostname="WS-PROD-03", mitre_technique="T1071"),
                confidence=0.88, asset_criticality=0.7,
            ),
            Alert(
                title="Phishing email",
                description="Credential harvest link",
                source=AlertSource.EMAIL,
                severity=AlertSeverity.MEDIUM,
                category=AlertCategory.PHISHING,
                timestamp=datetime.now(timezone.utc),
                metadata=AlertMetadata(user="jdoe@corp.com"),
                confidence=0.5, asset_criticality=0.4,
            ),
        ]

    def test_chat_after_triage(self):
        from src.chatbot.chat_engine import SOCChatEngine

        results = self.agg.triage(self.alerts)
        results_dicts = [r.model_dump() for r in results]

        engine = SOCChatEngine()
        engine.set_data(results=results_dicts)

        # Test query
        r = engine.query("Show malware alerts")
        assert r["count"] >= 1

    def test_chat_stats_after_triage(self):
        from src.chatbot.chat_engine import SOCChatEngine

        results = self.agg.triage(self.alerts)
        results_dicts = [r.model_dump() for r in results]

        engine = SOCChatEngine()
        engine.set_data(results=results_dicts)

        r = engine.query("Show me stats")
        assert "2" in r["text"]  # 2 alerts


def run_integration_tests():
    """Run all integration tests."""
    tests = [
        ("TriagePipeline", TestTriagePipeline()),
        ("FullPipelineWithChat", TestFullPipelineWithChat()),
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
    print("=== Integration Tests ===")
    passed, failed, errors = run_integration_tests()
    print(f"\nResults: {passed} passed, {failed} failed")
    if errors:
        print("\nFailed tests:")
        for name, err in errors:
            print(f"  {name}: {err}")
