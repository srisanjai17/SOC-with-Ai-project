"""Tests for the SOC chatbot — NL query parser and chat engine."""

import sys
sys.path.insert(0, '.')

from src.chatbot.query_parser import NLQueryParser, ParsedQuery
from src.chatbot.chat_engine import SOCChatEngine


class TestNLQueryParser:
    """Test the natural language query parser."""

    def setup_method(self):
        self.parser = NLQueryParser()

    def test_intent_search(self):
        q = self.parser.parse("Show me critical alerts")
        assert q.intent == "top"

    def test_intent_count(self):
        q = self.parser.parse("How many phishing alerts do we have?")
        assert q.intent == "count"

    def test_intent_stats(self):
        q = self.parser.parse("Show me stats")
        assert q.intent == "stats"

    def test_intent_help(self):
        q = self.parser.parse("Help")
        assert q.intent == "help"

    def test_intent_summary(self):
        q = self.parser.parse("What is the summary?")
        assert q.intent == "summary"

    def test_severity_critical(self):
        q = self.parser.parse("Show critical alerts")
        assert q.severity == "critical"

    def test_severity_high(self):
        q = self.parser.parse("Show high severity alerts")
        assert q.severity == "high"

    def test_severity_medium(self):
        q = self.parser.parse("Show medium alerts")
        assert q.severity == "medium"

    def test_severity_min_above(self):
        q = self.parser.parse("Show alerts above medium")
        assert q.severity_min == "medium"
        assert q.severity is None

    def test_time_range_hours(self):
        q = self.parser.parse("Show alerts in the last 24 hours")
        assert q.time_range_hours == 24

    def test_time_range_today(self):
        q = self.parser.parse("Show alerts from today")
        assert q.time_range_hours is not None

    def test_time_range_week(self):
        q = self.parser.parse("Show alerts from last week")
        assert q.time_range_hours == 168

    def test_category_malware(self):
        q = self.parser.parse("Show malware alerts")
        assert q.category == "malware"

    def test_category_phishing(self):
        q = self.parser.parse("Show phishing alerts")
        assert q.category == "phishing"

    def test_category_brute_force(self):
        q = self.parser.parse("Show brute force alerts")
        assert q.category == "brute_force"

    def test_category_ransomware(self):
        q = self.parser.parse("Show ransomware alerts")
        assert q.category == "malware"

    def test_ip_address(self):
        q = self.parser.parse("Show alerts from 10.0.5.32")
        assert q.source_ip == "10.0.5.32"

    def test_ip_address_2(self):
        q = self.parser.parse("Show alerts from 192.168.1.100")
        assert q.source_ip == "192.168.1.100"

    def test_user(self):
        q = self.parser.parse("Show alerts for user svc-backup")
        assert q.user is not None
        assert "svc-backup" in q.user.lower()

    def test_hostname(self):
        q = self.parser.parse("Show alerts on WS-PROD-03")
        assert q.hostname is not None
        assert "ws-prod-03" in q.hostname.lower()

    def test_mitre_technique(self):
        q = self.parser.parse("Show alerts with T1486")
        assert q.mitre_technique == "T1486"

    def test_mitre_technique_lower(self):
        q = self.parser.parse("Show alerts with t1003")
        assert q.mitre_technique == "T1003"

    def test_action_investigate(self):
        q = self.parser.parse("What needs investigation?")
        assert q.action == "investigate"

    def test_action_escalate(self):
        q = self.parser.parse("Show escalated alerts")
        assert q.action == "escalate"

    def test_limit(self):
        q = self.parser.parse("Show top 5 alerts")
        assert q.limit == 5

    def test_limit_max(self):
        q = self.parser.parse("Show top 200 alerts")
        assert q.limit == 100  # capped at 100

    def test_combined_query(self):
        q = self.parser.parse("Show critical malware alerts from 10.0.5.32 in the last 24 hours")
        assert q.severity == "critical"
        assert q.category == "malware"
        assert q.source_ip == "10.0.5.32"
        assert q.time_range_hours == 24

    def test_empty_query(self):
        q = self.parser.parse("")
        assert q.intent == "search"
        assert q.severity is None

    def test_raw_text_preserved(self):
        q = self.parser.parse("Show critical alerts")
        assert q.raw_text == "Show critical alerts"


class TestSOCChatEngine:
    """Test the chat engine with mock data."""

    def setup_method(self):
        self.engine = SOCChatEngine()
        self.mock_results = [
            {
                "alert_id": "alert-1",
                "action": "investigate",
                "group_id": "GRP-001",
                "priority": {"composite": 8.5, "threat_score": 0.9},
                "explanation": {
                    "summary": "[CRITICAL] Malware from 10.0.5.32",
                    "reasoning": "High severity ransomware",
                    "mitre_mapping": "T1486",
                    "recommended_actions": ["Block IP", "Isolate host"],
                },
            },
            {
                "alert_id": "alert-2",
                "action": "monitor",
                "group_id": None,
                "priority": {"composite": 3.2, "threat_score": 0.5},
                "explanation": {
                    "summary": "[MEDIUM] Phishing email",
                    "reasoning": "Medium severity phishing",
                    "mitre_mapping": "T1566",
                    "recommended_actions": ["Check URL"],
                },
            },
            {
                "alert_id": "alert-3",
                "action": "investigate",
                "group_id": "GRP-002",
                "priority": {"composite": 7.1, "threat_score": 0.8},
                "explanation": {
                    "summary": "[HIGH] Credential dump from 10.0.1.10",
                    "reasoning": "Credential access",
                    "mitre_mapping": "T1003",
                    "recommended_actions": ["Reset creds"],
                },
            },
        ]
        self.engine.set_data(results=self.mock_results)

    def test_set_data(self):
        assert len(self.engine._results) == 3

    def test_help_query(self):
        r = self.engine.query("Help")
        assert r["parsed_intent"] == "help"
        assert "Show me critical alerts" in r["text"]
        assert r["count"] == 0

    def test_stats_query(self):
        r = self.engine.query("Show me stats")
        assert r["parsed_intent"] == "stats"
        assert "3" in r["text"]  # 3 alerts
        assert "investigate" in r["text"]

    def test_count_query(self):
        r = self.engine.query("How many alerts?")
        assert r["parsed_intent"] == "count"
        assert r["count"] == 3

    def test_count_by_category(self):
        r = self.engine.query("How many malware alerts?")
        assert r["count"] >= 1

    def test_top_query(self):
        r = self.engine.query("Show top alerts")
        assert r["parsed_intent"] == "top"
        assert r["count"] == 3
        # Should be sorted by score
        assert "8.5" in r["text"]

    def test_search_by_ip(self):
        r = self.engine.query("Show alerts from 10.0.5.32")
        assert r["count"] == 1
        assert "alert-1" in str(r["data"])

    def test_search_by_mitre(self):
        r = self.engine.query("Show alerts with T1486")
        assert r["count"] == 1

    def test_search_by_action(self):
        r = self.engine.query("What needs investigation?")
        assert r["count"] == 2  # alert-1 and alert-3

    def test_search_by_severity(self):
        r = self.engine.query("Show critical alerts")
        assert r["count"] >= 1

    def test_no_results(self):
        r = self.engine.query("Show alerts from 192.168.99.99")
        assert r["count"] == 0
        assert "No" in r["text"]

    def test_suggestions(self):
        suggestions = self.engine.get_suggestions()
        assert len(suggestions) > 0
        assert any("critical" in s.lower() for s in suggestions)

    def test_explain_query(self):
        r = self.engine.query("Explain the highest priority alert")
        assert r["parsed_intent"] == "explain"
        assert r["count"] >= 1

    def test_summary_query(self):
        r = self.engine.query("Summary of all alerts")
        assert r["parsed_intent"] == "summary"
        assert "3" in r["text"]

    def test_empty_data(self):
        engine = SOCChatEngine()
        r = engine.query("Show critical alerts")
        assert r["count"] == 0


def run_chatbot_tests():
    """Run all chatbot tests."""
    parser_tests = TestNLQueryParser()
    engine_tests = TestSOCChatEngine()

    passed = 0
    failed = 0
    errors = []

    # Run parser tests
    for method_name in dir(parser_tests):
        if method_name.startswith("test_"):
            parser_tests.setup_method()
            try:
                getattr(parser_tests, method_name)()
                passed += 1
                print(f"   {method_name}")
            except Exception as e:
                failed += 1
                errors.append((method_name, str(e)))
                print(f"   {method_name}: {e}")

    # Run engine tests
    for method_name in dir(engine_tests):
        if method_name.startswith("test_"):
            engine_tests.setup_method()
            try:
                getattr(engine_tests, method_name)()
                passed += 1
                print(f"   {method_name}")
            except Exception as e:
                failed += 1
                errors.append((method_name, str(e)))
                print(f"   {method_name}: {e}")

    return passed, failed, errors


if __name__ == "__main__":
    print("=== Chatbot Tests ===")
    passed, failed, errors = run_chatbot_tests()
    print(f"\nResults: {passed} passed, {failed} failed")
    if errors:
        print("\nFailed tests:")
        for name, err in errors:
            print(f"  {name}: {err}")
