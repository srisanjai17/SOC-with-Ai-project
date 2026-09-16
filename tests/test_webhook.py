"""Tests for the Webhook Notification Engine."""

import json
import sys
import time

sys.path.insert(0, ".")

from src.soar.webhook_engine import (
    WebhookEngine,
    WebhookProvider,
    WebhookEvent,
    WebhookFormatter,
    WebhookConfig,
    WebhookDelivery,
    PD_SEVERITY,
    SEVERITY_EMOJI,
)

#  Test fixtures 

SAMPLE_INCIDENT = {
    "id": "INC-001",
    "title": "Ransomware detected on WS-PROD-03",
    "description": "Malware encryption detected",
    "severity": "P1",
    "status": "contained",
    "composite_score": 8.5,
    "category": "ransomware",
    "source_ip": "10.0.0.5",
    "hostname": "WS-PROD-03",
    "user": "jsmith",
    "mitre_technique": "T1486",
    "playbook_name": "Ransomware Containment",
    "assigned_to": "SOC Tier 2",
    "created_at": "2026-08-27T12:00:00Z",
    "sla_minutes": 15,
    "containment_steps": [
        {"action": "isolate_host", "label": "Isolate host", "status": "success"},
        {"action": "block_ip", "label": "Block IP", "status": "success"},
        {"action": "quarantine_file", "label": "Quarantine file", "status": "success"},
        {"action": "create_ticket", "label": "Create ticket", "status": "pending"},
    ],
}

MINIMAL_INCIDENT = {
    "id": "INC-002",
    "title": "Test incident",
    "severity": "P3",
    "status": "open",
    "composite_score": 4.0,
}


def run_tests():
    passed = 0
    failed = 0
    errors = []

    def assert_eq(name, actual, expected):
        nonlocal passed, failed
        if actual == expected:
            passed += 1
        else:
            failed += 1
            errors.append(f"  FAIL: {name} - expected {expected!r}, got {actual!r}")

    def assert_true(name, val):
        nonlocal passed, failed
        if val:
            passed += 1
        else:
            failed += 1
            errors.append(f"  FAIL: {name} - expected True")

    def assert_false(name, val):
        assert_true(name, not val)

    def assert_in(name, item, collection):
        nonlocal passed, failed
        if item in collection:
            passed += 1
        else:
            failed += 1
            errors.append(f"  FAIL: {name} - {item!r} not in {collection!r}")

    def assert_gt(name, actual, threshold):
        nonlocal passed, failed
        if actual > threshold:
            passed += 1
        else:
            failed += 1
            errors.append(f"  FAIL: {name} - expected > {threshold}, got {actual}")

    #  Formatter Tests 

    print("WebhookFormatter Tests:")

    # Slack
    slack = WebhookFormatter.format_slack(SAMPLE_INCIDENT, "incident_created")
    assert_eq("slack has blocks", "blocks" in slack, True)
    assert_eq("slack has text", "text" in slack, True)
    assert_eq("slack block count", len(slack["blocks"]), 6)
    assert_in("slack header", "Ransomware detected", slack["text"])
    assert_in("slack incident_id", "INC-001", str(slack))
    assert_in("slack source_ip", "10.0.0.5", str(slack))
    assert_in("slack score", "8.5", str(slack))

    # Slack with minimal incident
    slack_min = WebhookFormatter.format_slack(MINIMAL_INCIDENT, "incident_resolved")
    assert_in("slack_min resolved text", "Resolved", slack_min["text"])

    # Teams
    teams = WebhookFormatter.format_teams(SAMPLE_INCIDENT, "incident_escalated")
    assert_eq("teams type", teams["@type"], "MessageCard")
    assert_eq("teams color P1", teams["themeColor"], "FF0000")
    assert_in("teams summary", "Escalated", teams["summary"])
    assert_eq("teams has sections", "sections" in teams, True)
    assert_gt("teams facts count", len(teams["sections"][0]["facts"]), 3)

    # Teams P3 color
    teams_p3 = WebhookFormatter.format_teams(MINIMAL_INCIDENT, "incident_created")
    assert_eq("teams color P3", teams_p3["themeColor"], "FFD700")

    # PagerDuty
    pd = WebhookFormatter.format_pagerduty(SAMPLE_INCIDENT, "incident_created", "rkey123")
    assert_eq("pd routing_key", pd["routing_key"], "rkey123")
    assert_eq("pd event_action trigger", pd["event_action"], "trigger")
    assert_eq("pd dedup_key", pd["dedup_key"], "INC-001")
    assert_eq("pd severity", pd["payload"]["severity"], "critical")
    assert_eq("pd source", pd["payload"]["source"], "SOC-AI-Triage")
    assert_in("pd custom_details", "incident_id", pd["payload"]["custom_details"])

    # PagerDuty resolve
    pd_resolve = WebhookFormatter.format_pagerduty(SAMPLE_INCIDENT, "incident_resolved", "rkey")
    assert_eq("pd resolve action", pd_resolve["event_action"], "resolve")

    # PagerDuty P2/P3/P4 severity mapping
    assert_eq("pd P1=critical", PD_SEVERITY["P1"], "critical")
    assert_eq("pd P2=error", PD_SEVERITY["P2"], "error")
    assert_eq("pd P3=warning", PD_SEVERITY["P3"], "warning")
    assert_eq("pd P4=info", PD_SEVERITY["P4"], "info")

    # Severity emoji
    assert_eq("emoji P1", SEVERITY_EMOJI["P1"], ":red_circle:")
    assert_eq("emoji P4", SEVERITY_EMOJI["P4"], ":white_circle:")

    print("  All formatter tests passed")

    #  WebhookConfig Tests 

    print("WebhookConfig Tests:")

    cfg = WebhookConfig(
        id="wh-001", provider=WebhookProvider.SLACK, name="Test Slack",
        url="https://hooks.slack.com/services/T00/B00/xxx",
        enabled=True, events=["incident_created"],
        signing_secret="s3cret", routing_key="",
    )
    d = cfg.to_dict(mask_secrets=True)
    assert_eq("cfg id", d["id"], "wh-001")
    assert_eq("cfg provider", d["provider"], "slack")
    assert_eq("cfg name", d["name"], "Test Slack")
    assert_eq("cfg url masked", "/***" in d["url"], True)
    assert_eq("cfg secret masked", d["signing_secret"], "***")

    d_unmasked = cfg.to_dict(mask_secrets=False)
    assert_eq("cfg url unmasked", "hooks.slack.com" in d_unmasked["url"], True)
    assert_eq("cfg secret unmasked", d_unmasked["signing_secret"], "s3cret")

    # PagerDuty config with routing key masking
    pd_cfg = WebhookConfig(
        id="wh-002", provider=WebhookProvider.PAGERDUTY, name="PD",
        url="https://events.pagerduty.com", routing_key="1234567890abcd"
    )
    pd_d = pd_cfg.to_dict(mask_secrets=True)
    assert_in("pd routing masked", "***", pd_d["routing_key"])
    assert_in("pd routing last4", "abcd", pd_d["routing_key"])

    print("  All config tests passed")

    #  WebhookDelivery Tests 

    print("WebhookDelivery Tests:")

    delivery = WebhookDelivery(
        id="del-001", webhook_id="wh-001", event="incident_created",
        incident_id="INC-001", status="success", status_code=200,
        response_body="ok", duration_ms=142.5, timestamp="2026-08-27T12:00:00Z",
        payload_preview='{"blocks":...',
    )
    dd = delivery.to_dict()
    assert_eq("delivery id", dd["id"], "del-001")
    assert_eq("delivery status", dd["status"], "success")
    assert_eq("delivery code", dd["status_code"], 200)
    assert_eq("delivery duration", dd["duration_ms"], 142.5)

    print("  All delivery tests passed")

    #  WebhookEngine Tests 

    print("WebhookEngine Tests:")

    engine = WebhookEngine(dry_run=True)

    # Add webhooks
    wh1 = engine.add_webhook(
        "Slack SOC", WebhookProvider.SLACK,
        "https://hooks.slack.com/test",
        events=["incident_created", "incident_escalated", "incident_resolved"],
    )
    assert_eq("engine add", wh1.name, "Slack SOC")
    assert_true("engine add enabled", wh1.enabled)
    assert_eq("engine add events", len(wh1.events), 3)

    wh2 = engine.add_webhook(
        "Teams Alert", WebhookProvider.TEAMS,
        "https://outlook.office.com/test",
        events=["incident_created"],
    )
    wh3 = engine.add_webhook(
        "PagerDuty Critical", WebhookProvider.PAGERDUTY,
        "https://events.pagerduty.com",
        routing_key="test-routing-key-1234",
        events=["incident_created", "incident_escalated", "incident_resolved", "incident_closed", "sla_breached"],
    )

    # List
    all_wh = engine.get_all_webhooks()
    assert_eq("list count", len(all_wh), 3)
    assert_eq("list first", all_wh[0]["name"], "Slack SOC")

    # Get single
    wh_detail = engine.get_webhook(wh1.id)
    assert_eq("get webhook", wh_detail["name"], "Slack SOC")

    # Get non-existent
    assert_eq("get missing", engine.get_webhook("wh-999"), None)

    # Update
    updated = engine.update_webhook(wh1.id, {"name": "Slack SOC Updated"})
    assert_eq("update name", updated.name, "Slack SOC Updated")

    # Enable/disable
    assert_true("disable ok", engine.disable_webhook(wh2.id))
    wh2_detail = engine.get_webhook(wh2.id)
    assert_false("disabled", wh2_detail["enabled"])

    assert_true("enable ok", engine.enable_webhook(wh2.id))
    wh2_detail = engine.get_webhook(wh2.id)
    assert_true("enabled", wh2_detail["enabled"])

    # Remove
    assert_true("remove ok", engine.remove_webhook(wh2.id))
    assert_eq("remove missing", engine.get_webhook(wh2.id), None)

    # Notify
    deliveries = engine.notify(WebhookEvent.INCIDENT_CREATED, SAMPLE_INCIDENT)
    assert_gt("notify creates deliveries", len(deliveries), 0)
    # wh1 (created+escalated+resolved) + wh3 (all events) = 2
    assert_eq("notify delivers to 2", len(deliveries), 2)

    # Stats after notify
    stats = engine.get_stats()
    assert_eq("stats total", stats["total_deliveries"], 2)
    assert_eq("stats successful", stats["successful"], 2)
    assert_eq("stats failed", stats["failed"], 0)
    assert_eq("stats active", stats["active_webhooks"], 2)

    # Notify with event filtering - only wh1 and wh3 have incident_escalated
    deliveries2 = engine.notify(WebhookEvent.INCIDENT_ESCALATED, SAMPLE_INCIDENT)
    assert_eq("escalated wh1+wh3", len(deliveries2), 2)

    # Notify with no matching webhooks
    engine.disable_webhook(wh1.id)
    deliveries3 = engine.notify(WebhookEvent.INCIDENT_CLOSED, SAMPLE_INCIDENT)
    # wh3 has incident_closed
    assert_eq("closed only wh3", len(deliveries3), 1)

    # Re-enable
    engine.enable_webhook(wh1.id)

    # Delivery log
    log = engine.get_delivery_log(limit=5)
    assert_gt("delivery log has entries", len(log), 0)
    assert_in("delivery log has status", "status", log[0])

    # Provider status
    prov_status = engine.get_provider_status()
    assert_in("provider slack", "slack", prov_status)
    assert_in("provider pagerduty", "pagerduty", prov_status)

    # Test webhook (dry run)
    test_result = engine.test_webhook(wh1.id)
    assert_eq("test ok", test_result["status"], "success")

    # Test missing webhook
    test_missing = engine.test_webhook("wh-999")
    assert_in("test missing error", "error", test_missing)

    print("  All engine tests passed")

    #  Integration: Webhook fires from TriageAggregator 

    print("TriageAggregator Webhook Integration Tests:")

    from src.engine.aggregator import TriageAggregator
    agg = TriageAggregator()
    assert_true("agg has webhook_engine", hasattr(agg, "webhook_engine"))
    assert_true("agg webhook_engine is WebhookEngine", isinstance(agg.webhook_engine, WebhookEngine))

    # Add a test webhook
    agg.webhook_engine.add_webhook(
        "Test Slack", WebhookProvider.SLACK,
        "https://hooks.slack.com/test",
        events=["incident_created"],
    )

    from src.models import Alert, AlertMetadata
    alerts = [
        Alert(
            title="Ransomware detected", description="Malware on endpoint",
            source="edr", severity="critical", category="malware",
            metadata=AlertMetadata(source_ip="10.0.0.1", hostname="DC-01"),
        ),
        Alert(
            title="Port scan from external", description="Scanning multiple ports",
            source="ids", severity="medium", category="reconnaissance",
            metadata=AlertMetadata(source_ip="203.0.113.50"),
        ),
    ]

    results = agg.triage(alerts)

    # Check that webhook notifications were fired
    webhook_stats = agg.webhook_engine.get_stats()
    assert_gt("agg webhook deliveries", webhook_stats["total_deliveries"], 0)
    assert_in("agg webhook has slack", "slack", webhook_stats["by_provider"])

    print("  All integration tests passed")

    #  Edge Cases 

    print("Edge Case Tests:")

    # Empty incident fields
    empty_inc = {"id": "INC-EMPTY", "title": "", "severity": "P3", "status": "open"}
    slack_empty = WebhookFormatter.format_slack(empty_inc, "incident_created")
    assert_eq("empty incident slack", "blocks" in slack_empty, True)

    teams_empty = WebhookFormatter.format_teams(empty_inc, "incident_created")
    assert_eq("empty incident teams", "@type" in teams_empty, True)

    pd_empty = WebhookFormatter.format_pagerduty(empty_inc, "incident_created", "key")
    assert_eq("empty incident pd", pd_empty["event_action"], "trigger")

    # Notify with no webhooks registered
    engine2 = WebhookEngine(dry_run=True)
    deliveries_empty = engine2.notify(WebhookEvent.INCIDENT_CREATED, SAMPLE_INCIDENT)
    assert_eq("no webhooks deliveries", len(deliveries_empty), 0)

    # Notify with all webhooks disabled
    engine.disable_webhook(wh1.id)
    engine.disable_webhook(wh3.id)
    deliveries_disabled = engine.notify(WebhookEvent.INCIDENT_CREATED, SAMPLE_INCIDENT)
    assert_eq("disabled webhooks 0 deliveries", len(deliveries_disabled), 0)
    engine.enable_webhook(wh1.id)
    engine.enable_webhook(wh3.id)

    # Delivery log limit
    log_limited = engine.get_delivery_log(limit=2)
    assert_eq("log limited", len(log_limited), 2)

    # WebhookConfig mask edge cases
    short_key_cfg = WebhookConfig(
        id="wh-short", provider=WebhookProvider.PAGERDUTY,
        name="Short", url="https://test.com", routing_key="abc"
    )
    short_d = short_key_cfg.to_dict(mask_secrets=True)
    assert_eq("short key masked", short_d["routing_key"], "***")

    empty_key_cfg = WebhookConfig(
        id="wh-empty", provider=WebhookProvider.PAGERDUTY,
        name="Empty", url="https://test.com", routing_key=""
    )
    empty_d = empty_key_cfg.to_dict(mask_secrets=True)
    assert_eq("empty key masked", empty_d["routing_key"], "")

    # Headers masking - only keys containing 'key', 'token', or 'secret' are masked
    hdr_cfg = WebhookConfig(
        id="wh-hdr", provider=WebhookProvider.SLACK,
        name="Headers", url="https://test.com",
        headers={"X-Api-Key": "secret-key-123", "X-Custom": "value"}
    )
    hdr_d = hdr_cfg.to_dict(mask_secrets=True)
    assert_eq("api-key header masked", hdr_d["headers"]["X-Api-Key"], "***")
    assert_eq("custom header ok", hdr_d["headers"]["X-Custom"], "value")

    print("  All edge case tests passed")

    #  Summary 

    return passed, failed, errors


if __name__ == "__main__":
    passed, failed, errors = run_tests()
    total = passed + failed
    print(f"\n{'='*60}")
    print(f"  Webhook Engine: {passed}/{total} tests passed")
    if errors:
        print(f"\n  Failures:")
        for e in errors:
            print(e)
    print(f"{'='*60}")
    if failed:
        sys.exit(1)
