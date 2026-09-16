"""Comprehensive tests for the core engine components:
  - Prioritizer (5-dimension scoring)
  - Filter (noise removal pipeline)
  - Correlator (alert clustering)
  - AdaptiveSeverityScorer (ML + reputation + history)
  - FeedbackLoop (analyst feedback → model adaptation)
  - Explainer (data-driven explanations)
"""


import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import sys
import math
from datetime import datetime, timedelta, timezone


#  Helpers 

def _alert(**overrides):
    """Create a valid Alert with sensible defaults."""
    from src.models import Alert, AlertMetadata
    defaults = dict(
        id="test-001",
        title="Test alert",
        description="Test alert description",
        source="edr",
        severity="medium",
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


# 
#  PRIORITIZER
# 

def run_prioritizer_tests():
    from src.engine.prioritizer import AlertPrioritizer
    from src.models import AlertSeverity

    p = AlertPrioritizer()
    ok = 0
    fail = 0
    total = 0

    def check(name, cond):
        nonlocal ok, fail, total
        total += 1
        if cond:
            ok += 1
            print(f"  PASS: {name}")
        else:
            fail += 1
            print(f"  FAIL: {name}")

    #  Threat Score 
    print("\n--- Prioritizer: Threat Score ---")
    crit = _alert(severity="critical")
    score = p._threat_score(crit)
    check("Critical = 1.0 base", score >= 1.0)

    high = _alert(severity="high")
    score = p._threat_score(high)
    check("High >= 0.75", score >= 0.75)

    low = _alert(severity="low")
    score = p._threat_score(low)
    check("Low ~0.25 (or category boost)", 0.2 <= score <= 0.4)

    info = _alert(severity="info")
    score = p._threat_score(info)
    check("Info < Low", score < p._threat_score(_alert(severity="low")))

    # MITRE technique bump
    mitre = _alert(severity="medium", metadata={"mitre_technique": "T1486"})
    score_mitre = p._threat_score(mitre)
    no_mitre = _alert(severity="medium", metadata={"mitre_technique": ""})
    score_no = p._threat_score(no_mitre)
    check("MITRE technique adds bump", score_mitre > score_no)

    # Threat intel match
    ti = _alert(severity="medium", threat_intel_match=True)
    score_ti = p._threat_score(ti)
    check("TI match adds bump", score_ti > score_no + 0.15)

    # Critical category
    crit_cat = _alert(severity="medium", category="data_exfiltration")
    score_crit_cat = p._threat_score(crit_cat)
    check("Data exfil category adds bump", score_crit_cat > 0.5)

    #  Asset Score 
    print("\n--- Prioritizer: Asset Score ---")
    high_asset = _alert(severity="medium")
    high_asset.asset_criticality = 0.9
    check("High asset = 0.9", p._asset_score(high_asset) == 0.9)

    low_asset = _alert(severity="medium")
    low_asset.asset_criticality = 0.2
    check("Low asset = 0.2", p._asset_score(low_asset) == 0.2)

    #  Confidence Score 
    print("\n--- Prioritizer: Confidence Score ---")
    normal = _alert(severity="medium")
    normal.confidence = 0.6
    check("Normal confidence = 0.6", p._confidence_score(normal) == 0.6)

    known_tp = _alert(severity="medium")
    known_tp.confidence = 0.6
    known_tp.is_known_true_positive = True
    check("Known TP boosts confidence", p._confidence_score(known_tp) > 0.6)

    known_fp = _alert(severity="medium")
    known_fp.confidence = 0.6
    known_fp.is_known_true_positive = False
    check("Known FP reduces confidence", p._confidence_score(known_fp) < 0.6)

    #  Temporal Score 
    print("\n--- Prioritizer: Temporal Score ---")
    fresh = _alert(severity="medium")
    fresh.timestamp = datetime.now(timezone.utc)
    ts_fresh = p._temporal_score(fresh)
    check("Fresh alert has high temporal", ts_fresh > 0.8)

    old = _alert(severity="medium")
    old.timestamp = datetime.now(timezone.utc) - timedelta(hours=72)
    ts_old = p._temporal_score(old)
    check("Old alert has lower temporal", ts_old < ts_fresh)

    #  Composite Score 
    print("\n--- Prioritizer: Composite ---")
    result = p.score(crit)
    check("Composite in 0-10", 0.0 <= result.composite <= 10.0)
    check("Critical scores high", result.composite >= 6.0)

    result_low = p.score(_alert(severity="info"))
    check("Info scores low", result_low.composite <= 4.0)

    check("Weights sum to 1.0", abs(sum(p.WEIGHTS.values()) - 1.0) < 0.001)

    #  Summary 
    print(f"\n  Prioritizer: {ok}/{total} passed, {fail} failed")
    return fail == 0


# 
#  FILTER
# 

def run_filter_tests():
    from src.engine.filter import (
        AlertFilter, KnownFalsePositiveFilter, LowConfidenceFilter,
        DuplicateFilter, MaintenanceWindowFilter, FilterContext,
    )
    from src.models import TriageAction

    ok = 0
    fail = 0
    total = 0

    def check(name, cond):
        nonlocal ok, fail, total
        total += 1
        if cond:
            ok += 1
            print(f"  PASS: {name}")
        else:
            fail += 1
            print(f"  FAIL: {name}")

    #  Known False Positive Filter 
    print("\n--- Filter: Known FP ---")
    f = KnownFalsePositiveFilter(name="test")
    ctx = FilterContext()
    fp = _alert(severity="medium")
    fp.is_known_true_positive = False
    check("FP -> AUTO_CLOSE", f.evaluate(fp, ctx) == TriageAction.AUTO_CLOSE)

    tp = _alert(severity="medium")
    tp.is_known_true_positive = True
    check("TP -> None (pass through)", f.evaluate(tp, ctx) is None)

    unknown = _alert(severity="medium")
    check("Unknown -> None", f.evaluate(unknown, ctx) is None)

    #  Low Confidence Filter 
    print("\n--- Filter: Low Confidence ---")
    lc = LowConfidenceFilter(name="test")
    ctx = FilterContext()
    low_info = _alert(severity="info")
    low_info.confidence = 0.1
    check("Low conf + info -> SUPPRESS", lc.evaluate(low_info, ctx) == TriageAction.SUPPRESS)

    low_med = _alert(severity="medium")
    low_med.confidence = 0.1
    check("Low conf + medium -> None", lc.evaluate(low_med, ctx) is None)

    high_info = _alert(severity="info")
    high_info.confidence = 0.5
    check("High conf + info -> None", lc.evaluate(high_info, ctx) is None)

    #  Duplicate Filter 
    print("\n--- Filter: Duplicates ---")
    df = DuplicateFilter(name="test")
    ctx = FilterContext()
    a1 = _alert(severity="medium")
    a1.metadata.rule_id = "RULE-001"
    a1.metadata.source_ip = "10.0.0.1"
    check("First alert -> None", df.evaluate(a1, ctx) is None)

    a2 = _alert(severity="medium")
    a2.metadata.rule_id = "RULE-001"
    a2.metadata.source_ip = "10.0.0.1"
    check("Duplicate alert -> SUPPRESS", df.evaluate(a2, ctx) == TriageAction.SUPPRESS)

    a3 = _alert(severity="medium")
    a3.metadata.rule_id = "RULE-002"  # different rule
    a3.metadata.source_ip = "10.0.0.1"
    check("Different rule -> None", df.evaluate(a3, ctx) is None)

    # No rule_id -> no dedup
    a4 = _alert(severity="medium")
    a4.metadata.rule_id = ""
    a4.metadata.source_ip = "10.0.0.1"
    check("No rule_id -> None", df.evaluate(a4, ctx) is None)

    #  Maintenance Window Filter 
    print("\n--- Filter: Maintenance ---")
    future = datetime.now(timezone.utc) + timedelta(hours=2)
    mw = MaintenanceWindowFilter(name="test", maintenance_until=future)
    ctx = FilterContext()

    low_in_mw = _alert(severity="low")
    check("Low in MW -> SUPPRESS", mw.evaluate(low_in_mw, ctx) == TriageAction.SUPPRESS)

    crit_in_mw = _alert(severity="critical")
    check("Critical in MW -> None", mw.evaluate(crit_in_mw, ctx) is None)

    past = datetime.now(timezone.utc) - timedelta(hours=1)
    mw_expired = MaintenanceWindowFilter(name="test", maintenance_until=past)
    ctx2 = FilterContext()
    low_expired = _alert(severity="low")
    check("Low after MW -> None", mw_expired.evaluate(low_expired, ctx2) is None)

    #  Full Pipeline 
    print("\n--- Filter: Pipeline ---")
    filt = AlertFilter()
    alerts = [
        _alert(id="a1", severity="medium"),
        _alert(id="a2", severity="info", confidence=0.05),
        _alert(id="a3", severity="medium"),
        _alert(id="a4", severity="low", is_known_true_positive=False),
    ]
    kept, suppressed = filt.filter_alerts(alerts)
    check("Pipeline filters FP", any(
        suppressed[a.id] == TriageAction.AUTO_CLOSE
        for a in [alerts[3]]
    ))
    check("Pipeline filters low conf", len(suppressed) >= 1)
    check("Some alerts kept", len(kept) >= 1)

    stats = filt.get_stats()
    check("Stats has suppressed count", stats["suppressed"] + stats["auto_closed"] >= 1)
    check("Stats has active rules", len(stats["active_rules"]) >= 3)

    #  Summary 
    print(f"\n  Filter: {ok}/{total} passed, {fail} failed")
    return fail == 0


# 
#  CORRELATOR
# 

def run_correlator_tests():
    from src.engine.correlator import (
        AlertCorrelator, SourceIPCorrelation, HostCorrelation,
        UserCorrelation,
    )

    ok = 0
    fail = 0
    total = 0

    def check(name, cond):
        nonlocal ok, fail, total
        total += 1
        if cond:
            ok += 1
            print(f"  PASS: {name}")
        else:
            fail += 1
            print(f"  FAIL: {name}")

    #  Source IP Correlation 
    print("\n--- Correlator: Source IP ---")
    sip = SourceIPCorrelation(name="test")
    a1 = _alert(severity="medium")
    a1.metadata.source_ip = "10.0.5.32"
    check("IP present -> key", sip.correlation_key(a1) == "src_ip:10.0.5.32")

    a2 = _alert(severity="medium")
    a2.metadata.source_ip = ""
    check("No IP -> None", sip.correlation_key(a2) is None)

    #  Host Correlation 
    print("\n--- Correlator: Host ---")
    hc = HostCorrelation(name="test")
    a3 = _alert(severity="medium")
    a3.metadata.hostname = "WS-PROD-03"
    check("Host present -> key", hc.correlation_key(a3) == "host:WS-PROD-03")

    a4 = _alert(severity="medium")
    a4.metadata.hostname = ""
    check("No host -> None", hc.correlation_key(a4) is None)

    #  User Correlation 
    print("\n--- Correlator: User ---")
    uc = UserCorrelation(name="test")
    a5 = _alert(severity="medium")
    a5.metadata.user = "jsmith"
    check("User present -> key", uc.correlation_key(a5) == "user:jsmith")

    #  Group Creation 
    print("\n--- Correlator: Groups ---")
    corr = AlertCorrelator()
    alerts = [
        _alert(id="a1", severity="medium", metadata={"source_ip": "10.0.5.32"}),
        _alert(id="a2", severity="medium", metadata={"source_ip": "10.0.5.32"}),
        _alert(id="a3", severity="medium", metadata={"source_ip": "10.0.5.32"}),
        _alert(id="a4", severity="low", metadata={"source_ip": "192.168.1.1"}),
    ]
    groups = corr.correlate(alerts)
    check("Created groups", len(groups) > 0)

    # Find the group for 10.0.5.32
    g = corr.get_group_for_alert("a1")
    check("a1 has a group", g is not None)
    check("Group has 3 alerts", len(g.alert_ids) == 3)
    check("Group ID format", g.group_id.startswith("GRP-"))

    g4 = corr.get_group_for_alert("a4")
    check("a4 has different group", g4 is not None and g4.group_id != g.group_id)

    #  Dedup within group 
    print("\n--- Correlator: Dedup ---")
    corr2 = AlertCorrelator()
    a_dup1 = _alert(id="dup1", severity="medium", metadata={"source_ip": "1.2.3.4"})
    a_dup2 = _alert(id="dup1", severity="medium", metadata={"source_ip": "1.2.3.4"})
    groups2 = corr2.correlate([a_dup1, a_dup2])
    g2 = corr2.get_group_for_alert("dup1")
    check("Duplicate alert_id not added twice", len(g2.alert_ids) == 1)

    #  Unknown alert 
    print("\n--- Correlator: No Match ---")
    corr3 = AlertCorrelator()
    a_no = _alert(id="no-group", severity="medium", metadata={"source_ip": "", "hostname": "", "user": ""})
    corr3.correlate([a_no])
    check("No group for alert without metadata", corr3.get_group_for_alert("no-group") is None)

    #  Summary 
    print(f"\n  Correlator: {ok}/{total} passed, {fail} failed")
    return fail == 0


# 
#  SCORER (AdaptiveSeverityScorer + IP Reputation + Historical DB)
# 

def run_scorer_tests():
    from src.engine.scorer import IPReputationDatabase, HistoricalIncidentDB, AdaptiveSeverityScorer

    ok = 0
    fail = 0
    total = 0

    def check(name, cond):
        nonlocal ok, fail, total
        total += 1
        if cond:
            ok += 1
            print(f"  PASS: {name}")
        else:
            fail += 1
            print(f"  FAIL: {name}")

    #  IP Reputation DB 
    print("\n--- Scorer: IP Reputation ---")
    ipdb = IPReputationDatabase()
    check("Known malicious IP", ipdb.lookup("203.0.113.45") > 0.5)
    check("Unknown IP -> 0.5", ipdb.lookup("1.2.3.4") == 0.5)
    check("Empty IP -> 0.5", ipdb.lookup("") == 0.5)

    # Feedback adjustment
    ipdb.record_feedback("1.2.3.4", True)  # TP -> IP is confirmed malicious
    tp_score = ipdb.lookup("1.2.3.4")
    check("TP feedback adjusts score", tp_score != 0.5)

    ipdb2 = IPReputationDatabase()
    ipdb2.record_feedback("10.0.0.1", False)  # FP -> IP is not malicious
    fp_score = ipdb2.lookup("10.0.0.1")
    check("FP feedback adjusts score", fp_score != 0.5)

    stats = ipdb.get_stats()
    check("Stats has known_malicious", stats["known_malicious"] > 0)
    check("Stats has feedback_adjusted", stats["feedback_adjusted"] > 0)

    #  Historical Incident DB 
    print("\n--- Scorer: Historical DB ---")
    hdb = HistoricalIncidentDB()

    # No history -> 0.5
    a1 = _alert(severity="medium", category="malware")
    check("No history -> 0.5", hdb.historical_risk(a1) == 0.5)

    # Record incidents
    a2 = _alert(severity="medium", category="phishing")
    a2.metadata.source_ip = "10.0.0.1"
    a2.metadata.mitre_technique = "T1566"
    hdb.record_incident(a2, True)   # TP
    hdb.record_incident(a2, True)   # TP
    hdb.record_incident(a2, False)  # FP

    # After recording: check historical risk
    risk = hdb.historical_risk(a2)
    check("Historical risk > 0.5 after TP", risk > 0.5)

    # Same IP should get higher risk
    risk_ip = hdb.historical_risk(a2)
    diff_alert = _alert(severity="medium", category="phishing")
    diff_alert.metadata.source_ip = "192.168.1.1"
    risk_diff = hdb.historical_risk(diff_alert)
    check("Same IP has higher risk", risk_ip >= risk_diff)

    stats = hdb.get_stats()
    check("Stats tracks categories", stats["categories_tracked"] > 0)
    check("Stats tracks total incidents", stats["total_incidents"] == 3)

    #  AdaptiveSeverityScorer 
    print("\n--- Scorer: Adaptive Scoring ---")
    scorer = AdaptiveSeverityScorer()

    # Score a critical alert
    crit = _alert(severity="critical", category="malware",
                  metadata={"source_ip": "203.0.113.45", "hostname": "DC-01",
                            "mitre_technique": "T1486"})
    crit.asset_criticality = 0.9
    result = scorer.score(crit)
    check("Score has composite", "composite" in result)
    check("Composite in 0-10", 0.0 <= result["composite"] <= 10.0)
    check("Score has factors", "factors" in result)
    check("Factors has base_severity", "base_severity" in result["factors"])
    check("Critical scores high", result["composite"] >= 4.0)

    # Score a low alert
    low = _alert(severity="info", category="reconnaissance",
                 metadata={"source_ip": "", "hostname": "", "user": "u1"})
    low.asset_criticality = 0.1
    low.confidence = 0.2
    result_low = scorer.score(low)
    check("Low alert scores lower", result_low["composite"] < result["composite"])

    # Check explanation context
    check("Has explanation_context", "explanation_context" in result)
    ctx = result["explanation_context"]
    check("Context has shap", "shap" in ctx)
    check("Context has enrichment", "enrichment" in ctx)
    check("Context has ensemble", "ensemble" in ctx)
    check("Context has confidence_breakdown", "confidence_breakdown" in ctx)
    check("Context has trust_indicators", "trust_indicators" in ctx)

    #  Record Feedback 
    print("\n--- Scorer: Feedback Recording ---")
    rl_result = scorer.record_feedback(crit, True)
    check("RL feedback returns result", isinstance(rl_result, dict))

    # Stats
    stats = scorer.get_stats()
    check("Stats has anomaly_detector", "anomaly_detector" in stats)
    check("Stats has autoencoder", "autoencoder" in stats)
    check("Stats has ip_reputation", "ip_reputation" in stats)
    check("Stats has historical_db", "historical_db" in stats)
    check("Stats has ensemble", "ensemble" in stats)
    check("Stats has rl_adapter", "rl_adapter" in stats)
    check("Stats has trust", "trust" in stats)
    check("Stats has weights", "weights" in stats)

    #  Multiple scores should show learning 
    print("\n--- Scorer: Learning ---")
    for i in range(5):
        scorer.record_feedback(
            _alert(severity="medium", category="malware",
                   metadata={"source_ip": f"10.0.{i}.1"}),
            True
        )
    check("IP reputation tracks feedback", scorer.ip_reputation.get_stats()["feedback_adjusted"] > 0)
    check("Historical DB tracks", scorer.historical_db.get_stats()["categories_tracked"] > 0)

    #  Summary 
    print(f"\n  Scorer: {ok}/{total} passed, {fail} failed")
    return fail == 0


# 
#  FEEDBACK LOOP
# 

def run_feedback_tests():
    from src.engine.feedback import FeedbackRecord, FeedbackStore, FeedbackLoop
    import tempfile, os

    ok = 0
    fail = 0
    total = 0

    def check(name, cond):
        nonlocal ok, fail, total
        total += 1
        if cond:
            ok += 1
            print(f"  PASS: {name}")
        else:
            fail += 1
            print(f"  FAIL: {name}")

    #  FeedbackRecord 
    print("\n--- Feedback: Record ---")
    rec = FeedbackRecord(alert_id="a1", is_true_positive=True, analyst_id="jones", note="Confirmed")
    check("Record has alert_id", rec.alert_id == "a1")
    check("Record has is_true_positive", rec.is_true_positive is True)
    check("Record has analyst_id", rec.analyst_id == "jones")
    check("Record has note", rec.note == "Confirmed")
    check("Record has timestamp", rec.timestamp is not None)

    d = rec.to_dict()
    check("to_dict has all fields", all(k in d for k in ["alert_id", "is_true_positive", "analyst_id", "note", "timestamp"]))

    rec2 = FeedbackRecord.from_dict(d)
    check("from_dict round-trip", rec2.alert_id == "a1" and rec2.is_true_positive is True)

    #  FeedbackStore 
    print("\n--- Feedback: Store ---")
    tmpfile = os.path.join(tempfile.gettempdir(), f"test_feedback_{os.getpid()}.jsonl")
    try:
        store = FeedbackStore(filepath=tmpfile)
        check("Empty store has 0 count", store.count == 0)
        check("Empty get_all", len(store.get_all()) == 0)

        store.add(rec)
        check("Count is 1", store.count == 1)
        check("get_all returns 1", len(store.get_all()) == 1)
        check("get_for_alert works", store.get_for_alert("a1") is not None)
        check("get_for_alert missing returns None", store.get_for_alert("missing") is None)

        rec3 = FeedbackRecord(alert_id="a2", is_true_positive=False)
        store.add(rec3)
        check("Count is 2", store.count == 2)

        # Persistence — reload from disk
        store2 = FeedbackStore(filepath=tmpfile)
        check("Persisted to disk", store2.count == 2)
        check("Persisted records match", store2.get_for_alert("a1") is not None)
    finally:
        if os.path.exists(tmpfile):
            os.unlink(tmpfile)

    #  FeedbackLoop 
    print("\n--- Feedback: Loop ---")
    tmpfile2 = os.path.join(tempfile.gettempdir(), f"test_fb_loop_{os.getpid()}.jsonl")
    try:
        store = FeedbackStore(filepath=tmpfile2)
        loop = FeedbackLoop(store=store)
        from src.engine.scorer import AdaptiveSeverityScorer
        scorer = AdaptiveSeverityScorer()
        loop.set_scorer(scorer)

        a1 = _alert(severity="high", category="malware",
                     metadata={"source_ip": "10.0.5.32"})
        result = loop.submit_feedback(a1, True, analyst_id="test", note="TP")
        check("Feedback recorded", result.get("feedback_recorded") is True)
        check("Store count is 1", store.count == 1)

        # Submit more feedback
        for i in range(10):
            loop.submit_feedback(
                _alert(severity="medium", category="phishing",
                       metadata={"source_ip": f"10.0.{i}.1"}),
                i % 3 != 0  # mix of TP and FP
            )
        check("Store count > 10", store.count > 10)

        # Metrics
        metrics = loop.get_metrics()
        check("Metrics has total_feedback", metrics["total_feedback"] > 0)
        check("Metrics has true_positives", metrics["true_positives"] > 0)
        check("Metrics has false_positives", metrics["false_positives"] >= 0)
        check("Metrics has overall_accuracy", metrics["overall_accuracy"] is not None)
        check("Metrics has recent_accuracy_50", "recent_accuracy_50" in metrics)

        # Stats
        stats = loop.get_stats()
        check("Stats has store", "store" in stats)
        check("Stats has metrics", "metrics" in stats)

        # Weight adaptation
        check("Weights still valid after feedback", all(
            0.01 <= v <= 0.5 for v in scorer._weights.values()
        ))
    finally:
        if os.path.exists(tmpfile2):
            os.unlink(tmpfile2)

    #  Summary 
    print(f"\n  Feedback: {ok}/{total} passed, {fail} failed")
    return fail == 0


# 
#  EXPLAINER
# 

def run_explainer_tests():
    from src.engine.explainer import AlertExplainer
    from src.models import PriorityScore, TriageAction, AlertExplanation

    e = AlertExplainer()
    ok = 0
    fail = 0
    total = 0

    def check(name, cond):
        nonlocal ok, fail, total
        total += 1
        if cond:
            ok += 1
            print(f"  PASS: {name}")
        else:
            fail += 1
            print(f"  FAIL: {name}")

    #  Basic Explanation 
    print("\n--- Explainer: Basic ---")
    alert = _alert(severity="critical", category="malware",
                   metadata={"source_ip": "10.0.5.32", "hostname": "DC-01",
                             "user": "admin", "mitre_technique": "T1486"})
    alert.asset_criticality = 0.9
    alert.confidence = 0.85
    alert.threat_intel_match = True

    score = PriorityScore(
        threat_score=0.95, asset_score=0.9, confidence_score=0.85,
        correlation_score=0.3, temporal_score=0.8, composite=8.5,
    )
    explanation = e.explain(alert, score, TriageAction.ESCALATE)
    check("Returns AlertExplanation", isinstance(explanation, AlertExplanation))
    check("Summary is non-empty", len(explanation.summary) > 0)
    check("Reasoning is non-empty", len(explanation.reasoning) > 0)
    check("Has recommended actions", len(explanation.recommended_actions) > 0)
    check("Has mitre_mapping", explanation.mitre_mapping == "T1486")
    check("Summary includes CRITICAL", "CRITICAL" in explanation.summary)
    check("Summary includes score", "8.5" in explanation.summary)
    check("Summary includes ESCALATE", "ESCALATE" in explanation.summary)

    #  With Adaptive Context 
    print("\n--- Explainer: Adaptive Context ---")
    ctx = {
        "factors": {
            "base_severity": 0.95,
            "ip_reputation": 0.8,
            "behavior_deviation": 0.6,
            "anomaly_score": 0.7,
            "historical_risk": 0.75,
            "confidence": 0.85,
            "asset_criticality": 0.9,
        },
        "explanation_context": {
            "ip_reputation_label": "known malicious",
            "behavior_label": "highly unusual",
            "anomaly_label": "strongly anomalous",
            "behavior_deviation_pct": 250.0,
            "shap": {
                "narrative": "SHAP narrative: base severity contributed 22%...",
                "feature_importance": {"base_severity": 0.22},
            },
            "confidence_breakdown": {"scores": {"if": 0.6}},
            "trust_indicators": ["warning_moderate_agreement"],
            "ensemble": {"composite_score": 7.5},
        },
    }
    explanation2 = e.explain(alert, score, TriageAction.ESCALATE, adaptive_context=ctx)
    check("Includes SHAP narrative", "SHAP narrative" in explanation2.reasoning)
    check("Includes IP reputation", "known malicious" in explanation2.reasoning.lower() or "malicious" in explanation2.reasoning.lower())
    check("Includes behavior deviation", "deviates" in explanation2.reasoning.lower() or "unusual" in explanation2.reasoning.lower())

    #  Low Severity Explanation 
    print("\n--- Explainer: Low Severity ---")
    low_alert = _alert(severity="info", category="reconnaissance",
                       metadata={"source_ip": "10.0.0.1"})
    low_alert.asset_criticality = 0.2
    low_alert.confidence = 0.3
    low_score = PriorityScore(
        threat_score=0.1, asset_score=0.2, confidence_score=0.3,
        correlation_score=0.0, temporal_score=0.4, composite=2.0,
    )
    explanation3 = e.explain(low_alert, low_score, TriageAction.MONITOR)
    check("Low severity summary", "INFO" in explanation3.summary)
    check("Low action", "MONITOR" in explanation3.summary)

    #  Recommended Actions 
    print("\n--- Explainer: Actions ---")
    check("Escalate has actions", len(explanation.recommended_actions) >= 3)

    # IP-specific action
    check("Has IP action", any("10.0.5.32" in a for a in explanation.recommended_actions))

    # User-specific action
    check("Has user action", any("admin" in a for a in explanation.recommended_actions))

    # Host action
    check("Has host action", any("DC-01" in a for a in explanation.recommended_actions))

    # MITRE action
    check("Has MITRE action", any("T1486" in a for a in explanation.recommended_actions))

    # Category action
    check("Has category action", any("malware" in a.lower() or "quarantine" in a.lower() for a in explanation.recommended_actions))

    #  Suppress Action 
    print("\n--- Explainer: Suppress ---")
    suppressed = e.explain(low_alert, low_score, TriageAction.SUPPRESS)
    check("Suppressed has single action", len(suppressed.recommended_actions) == 1)
    check("Suppressed action says no action needed", "No analyst action" in suppressed.recommended_actions[0])

    #  MITRE Inference 
    print("\n--- Explainer: MITRE Inference ---")
    no_mitre = _alert(severity="medium", category="phishing",
                      metadata={"mitre_technique": ""})
    explanation4 = e.explain(no_mitre, low_score, TriageAction.INVESTIGATE)
    check("MITRE inferred from category", explanation4.mitre_mapping == "T1566")

    no_mitre2 = _alert(severity="medium", category="lateral_movement",
                       metadata={"mitre_technique": ""})
    explanation5 = e.explain(no_mitre2, low_score, TriageAction.INVESTIGATE)
    check("Lateral movement -> T1021", explanation5.mitre_mapping == "T1021")

    #  Reasoning Content 
    print("\n--- Explainer: Reasoning Content ---")
    check("Reasoning has composite score", "8.5" in explanation.reasoning)
    check("Reasoning has threat assessment", "threat" in explanation.reasoning.lower())
    check("Reasoning has confidence", "85%" in explanation.reasoning)
    check("Reasoning has action rationale", "escalated" in explanation.reasoning.lower() or "ESCALATED" in explanation.reasoning)

    #  Summary 
    print(f"\n  Explainer: {ok}/{total} passed, {fail} failed")
    return fail == 0


# 
#  MAIN
# 

def run_all_engine_tests():
    results = []
    results.append(("Prioritizer", run_prioritizer_tests()))
    results.append(("Filter", run_filter_tests()))
    results.append(("Correlator", run_correlator_tests()))
    results.append(("Scorer", run_scorer_tests()))
    results.append(("Feedback", run_feedback_tests()))
    results.append(("Explainer", run_explainer_tests()))

    all_pass = all(r[1] for r in results)
    print(f"\n{'='*60}")
    for name, passed in results:
        status = "PASS" if passed else "FAIL"
        print(f"  {name}: {status}")
    print(f"{'='*60}")
    return all_pass


if __name__ == "__main__":
    success = run_all_engine_tests()
    sys.exit(0 if success else 1)
