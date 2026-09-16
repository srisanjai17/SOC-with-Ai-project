"""Pydantic request/response validation models for the SOC with AI API.

Every POST/PUT/PATCH endpoint should accept one of these models
instead of raw dicts or `request: Request` + manual parsing.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Optional

from pydantic import BaseModel, Field, field_validator


# 
# Auth
# 

class LoginRequest(BaseModel):
    username: str = Field(..., min_length=1, max_length=100, pattern=r"^[a-zA-Z0-9_-]+$")
    password: str = Field(..., min_length=1, max_length=256)


class CreateUserRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=100, pattern=r"^[a-zA-Z0-9_-]+$")
    password: str = Field(..., min_length=8, max_length=256)
    display_name: str = Field("", max_length=200)
    role: str = Field("analyst", pattern=r"^(admin|analyst|viewer)$")


class CreateKeyRequest(BaseModel):
    label: str = Field("", max_length=200)
    role: str = Field("", pattern=r"^(|admin|analyst|viewer)$")


class ChangePasswordRequest(BaseModel):
    current_password: str = Field(..., min_length=1, max_length=256)
    new_password: str = Field(..., min_length=8, max_length=256)


class TwoFAVerifyRequest(BaseModel):
    code: str = Field(..., min_length=6, max_length=6, pattern=r"^\d{6}$")


# 
# Alerts & Triage
# 

class AlertItem(BaseModel):
    title: str = Field(..., min_length=1, max_length=500)
    description: str = Field("", max_length=2000)
    source: str = Field("unknown", max_length=100)
    severity: str = Field("medium", pattern=r"^(critical|high|medium|low|info)$")
    category: str = Field("unknown", max_length=100)
    source_ip: str = Field("0.0.0.0", max_length=45)
    destination_ip: str = Field("", max_length=45)
    source_port: int = Field(0, ge=0, le=65535)
    destination_port: int = Field(0, ge=0, le=65535)
    protocol: str = Field("", max_length=20)
    timestamp: Optional[str] = Field(None, description="ISO format datetime string")
    confidence: float = Field(0.5, ge=0.0, le=1.0)
    metadata: dict = Field(default_factory=dict)


class TriageRequest(list[AlertItem]):
    """Triage accepts a raw list of alerts (not wrapped in {"alerts": [...]})"""
    pass


class FeedbackRequest(BaseModel):
    alert_id: str = Field(..., min_length=1, max_length=100)
    is_true_positive: bool
    analyst_id: str = Field("analyst", max_length=100)
    note: str = Field("", max_length=500)
    composite_score: float = Field(5.0, ge=0.0, le=10.0)


class ChatRequest(BaseModel):
    message: str = Field(..., min_length=1, max_length=1000)


class SearchRequest(BaseModel):
    query: str = Field(..., min_length=1, max_length=500)
    limit: int = Field(50, ge=1, le=500)


class WorkflowTriggerRequest(BaseModel):
    workflow_id: str = Field(..., min_length=1, max_length=100)
    context: dict[str, Any] = Field(default_factory=dict)


# 
# Network / Capture
# 

class CaptureStartRequest(BaseModel):
    interface: str = Field("auto", max_length=100)
    filter_bpf: str = Field("", max_length=500)
    max_packets: int = Field(0, ge=0, description="0 = unlimited")


class CaptureDemoRequest(BaseModel):
    count: int = Field(100, ge=1, le=10000)
    interval: float = Field(0.05, ge=0.001, le=1.0)


class CapturePcapRequest(BaseModel):
    pcap_path: str = Field(..., min_length=1, max_length=500)


class RateLimitRequest(BaseModel):
    max_pps: int = Field(1000, ge=1, le=1000000)
    burst: int = Field(100, ge=1, le=100000)


class IsolateIPRequest(BaseModel):
    ip: str = Field(..., min_length=7, max_length=45)
    reason: str = Field("Admin action", max_length=500)


class BlockIPRequest(BaseModel):
    ip: str = Field(..., min_length=7, max_length=45)
    reason: str = Field("Admin action", max_length=500)


class QuarantineRequest(BaseModel):
    ip: str = Field(..., min_length=7, max_length=45)
    reason: str = Field("Admin action", max_length=500)


class WatchdogStartRequest(BaseModel):
    mode: str = Field("demo", pattern=r"^(demo|live|hybrid)$")


class DeviceAddRequest(BaseModel):
    ip: str = Field(..., min_length=7, max_length=45)
    name: str = Field("", max_length=100)
    device_type: str = Field("unknown", max_length=50)


class FileScanRequest(BaseModel):
    path: str = Field(..., min_length=1, max_length=500)
    scan_type: str = Field("yara", pattern=r"^(yara|clamav|both)$")


class SuricataWatcherRequest(BaseModel):
    eve_json_path: str = Field(..., min_length=1, max_length=500)
    poll_interval: float = Field(1.0, ge=0.1, le=60.0)


class ZeekWatcherRequest(BaseModel):
    log_dir: str = Field(..., min_length=1, max_length=500)
    poll_interval: float = Field(1.0, ge=0.1, le=60.0)


class GenericWatcherRequest(BaseModel):
    log_path: str = Field(..., min_length=1, max_length=500)
    format: str = Field("json", pattern=r"^(json|csv|syslog|auto)$")
    poll_interval: float = Field(1.0, ge=0.1, le=60.0)


class ThreatInjectRequest(BaseModel):
    threat_type: str = Field(..., min_length=1, max_length=50)
    source_ip: str = Field("185.220.101.1", max_length=45)
    destination_ip: str = Field("10.0.1.5", max_length=45)
    destination_port: int = Field(4444, ge=1, le=65535)


class DefenseModeRequest(BaseModel):
    mode: str = Field(..., pattern=r"^(passive|active|aggressive)$")


class AutoIsolationConfigureRequest(BaseModel):
    threshold: float = Field(0.7, ge=0.0, le=1.0)
    action: str = Field("isolate", pattern=r"^(block|isolate|quarantine|alert)$")
    enabled: bool = True


class AutoIsolationWhitelistRequest(BaseModel):
    ip: str = Field(..., min_length=7, max_length=45)
    reason: str = Field("", max_length=200)


# 
# AI / ML
# 

class ClassifyTrafficRequest(BaseModel):
    src_ip: str = Field("10.0.0.1", max_length=45)
    dst_ip: str = Field("10.0.0.2", max_length=45)
    src_port: int = Field(0, ge=0, le=65535)
    dst_port: int = Field(0, ge=0, le=65535)
    protocol: str = Field("TCP", max_length=10)
    length: int = Field(64, ge=0)
    payload: str = Field("", max_length=10000)


class PhishingURLRequest(BaseModel):
    url: str = Field(..., min_length=1, max_length=2000)


class PhishingEmailRequest(BaseModel):
    subject: str = Field("", max_length=500)
    body: str = Field("", max_length=10000)
    sender: str = Field("", max_length=200)
    urls: list[str] = Field(default_factory=list, max_length=50)


class PhishingDNSRequest(BaseModel):
    domain: str = Field(..., min_length=1, max_length=253)
    query_type: str = Field("A", max_length=10)


class BehaviorObserveRequest(BaseModel):
    source_ip: str = Field(..., min_length=1, max_length=45)
    event_type: str = Field(..., min_length=1, max_length=50)
    details: dict[str, Any] = Field(default_factory=dict)


class LearningSampleRequest(BaseModel):
    features: dict[str, float] = Field(..., min_length=1)
    label: Optional[str] = None


class LearningBatchRequest(BaseModel):
    samples: list[LearningSampleRequest] = Field(..., min_length=1, max_length=10000)


class RetrainRequest(BaseModel):
    model_name: str = Field("isolation_forest", max_length=100)


class PredictionLogRequest(BaseModel):
    alert_id: str = Field(..., min_length=1, max_length=100)
    predicted_class: str = Field(..., min_length=1, max_length=50)
    confidence: float = Field(..., ge=0.0, le=1.0)
    features: dict[str, float] = Field(default_factory=dict)


class ScannerScanRequest(BaseModel):
    file_path: str = Field(..., min_length=1, max_length=500)
    scan_type: str = Field("yara", pattern=r"^(yara|clamav|both|entropy)$")


class BatchPhishingRequest(BaseModel):
    urls: list[str] = Field(..., min_length=1, max_length=1000)


# 
# Security / SOAR / Threat Intel
# 

class ThreatIntelLookupRequest(BaseModel):
    ioc: str = Field(..., min_length=1, max_length=500)
    ioc_type: str = Field("auto", pattern=r"^(auto|ip|domain|hash|url|email)$")


class AddIOCRequest(BaseModel):
    ioc: str = Field(..., min_length=1, max_length=500)
    ioc_type: str = Field(..., pattern=r"^(ip|domain|hash|url|email)$")
    threat_type: str = Field("unknown", max_length=100)
    confidence: float = Field(0.5, ge=0.0, le=1.0)
    source: str = Field("manual", max_length=100)


class EnrichRequest(BaseModel):
    alert_id: str = Field(..., min_length=1, max_length=100)
    source_ip: str = Field("", max_length=45)
    destination_ip: str = Field("", max_length=45)
    domain: str = Field("", max_length=253)


class EnrichPacketRequest(BaseModel):
    src_ip: str = Field("", max_length=45)
    dst_ip: str = Field("", max_length=45)
    src_port: int = Field(0, ge=0, le=65535)
    dst_port: int = Field(0, ge=0, le=65535)
    protocol: str = Field("", max_length=10)
    payload_hex: str = Field("", max_length=10000)


class FeedConfigureRequest(BaseModel):
    feed_name: str = Field(..., min_length=1, max_length=100)
    feed_url: str = Field("", max_length=500)
    api_key: str = Field("", max_length=500)
    enabled: bool = True


class FeedQueryRequest(BaseModel):
    query: str = Field(..., min_length=1, max_length=500)
    feed_names: list[str] = Field(default_factory=list)


class SOARProcessRequest(BaseModel):
    event_type: str = Field(..., min_length=1, max_length=100)
    source_ip: str = Field("", max_length=45)
    destination_ip: str = Field("", max_length=45)
    severity: str = Field("medium", pattern=r"^(critical|high|medium|low|info)$")
    category: str = Field("unknown", max_length=100)
    details: dict[str, Any] = Field(default_factory=dict)


class HuntQueryRequest(BaseModel):
    query: str = Field(..., min_length=1, max_length=2000)


class WidgetCreateRequest(BaseModel):
    widget_type: str = Field(..., pattern=r"^(metrics|chart|table|top_n|gauge|map|timeline|sparkline)$")
    title: str = Field(..., min_length=1, max_length=200)
    config: dict[str, Any] = Field(default_factory=dict)
    position: dict[str, int] = Field(default_factory=lambda: {"x": 0, "y": 0, "w": 4, "h": 3})


class WidgetUpdateRequest(BaseModel):
    title: Optional[str] = Field(None, max_length=200)
    config: Optional[dict[str, Any]] = None
    position: Optional[dict[str, int]] = None


class IncidentRespondRequest(BaseModel):
    incident_id: str = Field(..., min_length=1, max_length=100)
    action: str = Field(..., pattern=r"^(isolate|block|quarantine|investigate|escalate|suppress)$")
    target_ip: str = Field("", max_length=45)
    reason: str = Field("", max_length=500)


class KillChainRunRequest(BaseModel):
    attack_type: str = Field("full", pattern=r"^(full|recon|delivery|exploitation|c2)$")
    source_ip: str = Field("185.220.101.1", max_length=45)
    target_ip: str = Field("10.0.1.5", max_length=45)


# 
# Reports & Analytics
# 

class ReportGenerateRequest(BaseModel):
    incident_id: str = Field("default", max_length=100)
    incident_data: dict[str, Any] = Field(default_factory=dict)
    format: str = Field("json", pattern=r"^(json|html|pdf|markdown)$")


class SOCReportRequest(BaseModel):
    report_type: str = Field("on_demand", max_length=50)
    period_hours: int = Field(24, ge=1, le=720)


class SOCReportCompareRequest(BaseModel):
    report_a_id: str = Field(..., min_length=1, max_length=100)
    report_b_id: str = Field(..., min_length=1, max_length=100)


class SchedulerConfigureRequest(BaseModel):
    cron: str = Field(..., min_length=5, max_length=100)
    enabled: bool = True
    report_type: str = Field("morning", max_length=50)


class SchedulerEmailRequest(BaseModel):
    smtp_host: str = Field(..., min_length=1, max_length=200)
    smtp_port: int = Field(587, ge=1, le=65535)
    smtp_user: str = Field("", max_length=200)
    smtp_password: str = Field("", max_length=200)
    use_tls: bool = True


class SchedulerRecipientRequest(BaseModel):
    email: str = Field(..., min_length=5, max_length=200)
    name: str = Field("", max_length=200)


class IngestParseRequest(BaseModel):
    data: str = Field(..., min_length=1, max_length=100000)
    format: str = Field("json", pattern=r"^(json|csv|syslog|zeek|suricata)$")


# 
# Admin
# 

class IPBlacklistRequest(BaseModel):
    ip: str = Field(..., min_length=7, max_length=45)
    reason: str = Field("Manual blacklist", max_length=500)


# 
# Webhooks
# 

class WebhookCreateRequest(BaseModel):
    url: str = Field(..., min_length=5, max_length=500)
    events: list[str] = Field(default_factory=lambda: ["alert.critical"])
    secret: str = Field("", max_length=200)
    enabled: bool = True


class WebhookUpdateRequest(BaseModel):
    url: Optional[str] = Field(None, max_length=500)
    events: Optional[list[str]] = None
    enabled: Optional[bool] = None
