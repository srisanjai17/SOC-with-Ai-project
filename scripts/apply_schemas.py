#!/usr/bin/env python3
"""Apply Pydantic validation schemas to all POST/PUT/PATCH endpoints.

Reads each router file, finds endpoints that accept Request/dict bodies,
and replaces them with the appropriate Pydantic model.
"""

import re
import sys
from pathlib import Path

# Mapping: (router_file, func_name, schema_class)
# Only endpoints that currently accept `request: Request` or raw dicts
SCHEMA_MAP = {
    #  auth.py 
    ("auth.py", "auth_login"): "LoginRequest",
    ("auth.py", "auth_create_user"): "CreateUserRequest",
    ("auth.py", "auth_create_key"): "CreateKeyRequest",
    ("auth.py", "change_password"): "ChangePasswordRequest",
    ("auth.py", "verify_2fa"): "TwoFAVerifyRequest",
    #  alerts.py 
    ("alerts.py", "triage_alerts"): "TriageRequest",
    ("alerts.py", "submit_feedback"): "FeedbackRequest",
    ("alerts.py", "submit_standalone_feedback"): "FeedbackRequest",
    ("alerts.py", "chat"): "ChatRequest",
    ("alerts.py", "search"): "SearchRequest",
    ("alerts.py", "trigger_workflow"): "WorkflowTriggerRequest",
    #  ai.py 
    ("ai.py", "classify_traffic"): "ClassifyTrafficRequest",
    ("ai.py", "phishing_analyze_url"): "PhishingURLRequest",
    ("ai.py", "phishing_analyze_email"): "PhishingEmailRequest",
    ("ai.py", "phishing_analyze_dns"): "PhishingDNSRequest",
    ("ai.py", "phishing_analyze_url"): "PhishingURLRequest",
    ("ai.py", "analyze_phishing_url"): "PhishingURLRequest",
    ("ai.py", "batch_analyze_phishing"): "BatchPhishingRequest",
    ("ai.py", "add_sample"): "LearningSampleRequest",
    ("ai.py", "add_batch"): "LearningBatchRequest",
    ("ai.py", "retrain_model"): "RetrainRequest",
    ("ai.py", "log_prediction"): "PredictionLogRequest",
    ("ai.py", "scanner_scan"): "ScannerScanRequest",
    ("ai.py", "behavior_observe"): "BehaviorObserveRequest",
    #  network.py 
    ("network.py", "start_capture"): "CaptureStartRequest",
    ("network.py", "generate_demo_traffic"): "CaptureDemoRequest",
    ("network.py", "capture_pcap"): "CapturePcapRequest",
    ("network.py", "rate_limit_update"): "RateLimitRequest",
    ("network.py", "isolate_ip"): "IsolateIPRequest",
    ("network.py", "quarantine_endpoint"): "QuarantineRequest",
    ("network.py", "blacklist_ip"): "IPBlacklistRequest",
    ("network.py", "firewall_block"): "BlockIPRequest",
    ("network.py", "firewall_unblock"): "BlockIPRequest",
    ("network.py", "firewall_quarantine"): "QuarantineRequest",
    ("network.py", "block_ip_real"): "BlockIPRequest",
    ("network.py", "quarantine_ip_real"): "QuarantineRequest",
    ("network.py", "isolate_ip_real"): "IsolateIPRequest",
    ("network.py", "watcher_suricata"): "SuricataWatcherRequest",
    ("network.py", "watcher_zeek"): "ZeekWatcherRequest",
    ("network.py", "watcher_generic"): "GenericWatcherRequest",
    ("network.py", "inject_threat"): "ThreatInjectRequest",
    ("network.py", "defense_mode"): "DefenseModeRequest",
    ("network.py", "filescan_scan"): "FileScanRequest",
    ("network.py", "network_device_add"): "DeviceAddRequest",
    ("network.py", "auto_isolation_configure"): "AutoIsolationConfigureRequest",
    ("network.py", "auto_isolation_whitelist_add"): "AutoIsolationWhitelistRequest",
    #  security.py 
    ("security.py", "threat_intel_lookup"): "ThreatIntelLookupRequest",
    ("security.py", "add_ioc"): "AddIOCRequest",
    ("security.py", "enrich_alert"): "EnrichRequest",
    ("security.py", "enrich_packet"): "EnrichPacketRequest",
    ("security.py", "configure_feed"): "FeedConfigureRequest",
    ("security.py", "query_feeds"): "FeedQueryRequest",
    ("security.py", "soar_process_event"): "SOARProcessRequest",
    ("security.py", "hunt_query"): "HuntQueryRequest",
    ("security.py", "widgets_create"): "WidgetCreateRequest",
    ("security.py", "widgets_update"): "WidgetUpdateRequest",
    ("security.py", "incident_respond"): "IncidentRespondRequest",
    ("security.py", "killchain_run"): "KillChainRunRequest",
    #  reports.py 
    ("reports.py", "generate_report"): "ReportGenerateRequest",
    ("reports.py", "soc_generate_report"): "SOCReportRequest",
    ("reports.py", "soc_report_compare_post"): "SOCReportCompareRequest",
    ("reports.py", "scheduler_configure"): "SchedulerConfigureRequest",
    ("reports.py", "scheduler_configure_email"): "SchedulerEmailRequest",
    ("reports.py", "scheduler_add_recipient"): "SchedulerRecipientRequest",
    ("reports.py", "scheduler_remove_recipient"): "SchedulerRecipientRequest",
    ("reports.py", "ingest_parse"): "IngestParseRequest",
    #  websockets.py 
    ("websockets.py", "create_webhook"): "WebhookCreateRequest",
    ("websockets.py", "update_webhook"): "WebhookUpdateRequest",
}

# The schema imports needed per router
SCHEMA_IMPORTS = {
    "auth.py": [
        "LoginRequest", "CreateUserRequest", "CreateKeyRequest",
        "ChangePasswordRequest", "TwoFAVerifyRequest",
    ],
    "alerts.py": [
        "TriageRequest", "FeedbackRequest", "ChatRequest",
        "SearchRequest", "WorkflowTriggerRequest",
    ],
    "ai.py": [
        "ClassifyTrafficRequest", "PhishingURLRequest", "PhishingEmailRequest",
        "PhishingDNSRequest", "BatchPhishingRequest", "LearningSampleRequest",
        "LearningBatchRequest", "RetrainRequest", "PredictionLogRequest",
        "ScannerScanRequest", "BehaviorObserveRequest",
    ],
    "network.py": [
        "CaptureStartRequest", "CaptureDemoRequest", "CapturePcapRequest",
        "RateLimitRequest", "IsolateIPRequest", "BlockIPRequest",
        "QuarantineRequest", "IPBlacklistRequest",
        "SuricataWatcherRequest", "ZeekWatcherRequest", "GenericWatcherRequest",
        "ThreatInjectRequest", "DefenseModeRequest", "FileScanRequest",
        "DeviceAddRequest", "AutoIsolationConfigureRequest", "AutoIsolationWhitelistRequest",
    ],
    "security.py": [
        "ThreatIntelLookupRequest", "AddIOCRequest", "EnrichRequest",
        "EnrichPacketRequest", "FeedConfigureRequest", "FeedQueryRequest",
        "SOARProcessRequest", "HuntQueryRequest",
        "WidgetCreateRequest", "WidgetUpdateRequest",
        "IncidentRespondRequest", "KillChainRunRequest",
    ],
    "reports.py": [
        "ReportGenerateRequest", "SOCReportRequest", "SOCReportCompareRequest",
        "SchedulerConfigureRequest", "SchedulerEmailRequest",
        "SchedulerRecipientRequest", "IngestParseRequest",
    ],
    "websockets.py": [
        "WebhookCreateRequest", "WebhookUpdateRequest",
    ],
}


def apply_schemas(router_dir: Path):
    for filename, schemas in SCHEMA_IMPORTS.items():
        filepath = router_dir / filename
        if not filepath.exists():
            print(f"SKIP: {filename} not found")
            continue

        content = filepath.read_text(encoding="utf-8")
        modified = False

        # 1. Add import if not present
        import_line = "from src.api.schemas import " + ", ".join(sorted(set(schemas)))
        if "from src.api.schemas import" not in content:
            # Insert after the last import line
            lines = content.split("\n")
            last_import = 0
            for i, line in enumerate(lines):
                if line.startswith("from ") or line.startswith("import "):
                    last_import = i
            lines.insert(last_import + 1, import_line)
            content = "\n".join(lines)
            modified = True

        # 2. Replace function signatures
        for (rfile, func_name), schema_class in SCHEMA_MAP.items():
            if rfile != filename:
                continue

            # Pattern: async def func_name(request: Request, ...) or async def func_name(body: dict, ...)
            # Replace with: async def func_name(body: SchemaClass, ...)
            patterns = [
                # request: Request with other params
                (rf"(async\s+def\s+{func_name}\()(.*?)(request:\s*Request)(.*?)\)", r"\1\2body: " + schema_class + r"\4)"),
                # body: dict
                (rf"(async\s+def\s+{func_name}\()(.*?)(body:\s*dict)(.*?)\)", r"\1\2body: " + schema_class + r"\4)"),
            ]

            for pattern, replacement in patterns:
                new_content = re.sub(pattern, replacement, content, count=1)
                if new_content != content:
                    content = new_content
                    modified = True
                    break

        if modified:
            filepath.write_text(content, encoding="utf-8")
            print(f"Updated: {filename}")
        else:
            print(f"No changes: {filename}")


if __name__ == "__main__":
    apply_schemas(Path("src/api/routers"))
    print("\nDone!")
