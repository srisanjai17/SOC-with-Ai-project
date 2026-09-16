"""
Prometheus Metrics Collector for SOC with AI

Exports system metrics in Prometheus format for scraping by Prometheus server
and visualization in Grafana dashboards.

Metrics tracked:
- System health (uptime, memory, CPU)
- Alert pipeline (received, filtered, suppressed, escalated)
- AI model performance (accuracy, precision, recall, F1, inference time)
- Network monitoring (packets captured, threats detected, IPs blocked)
- Incident response (incidents created, contained, SLA breaches)
- Threat hunting (queries executed, events scanned, anomalies found)
- WebSocket connections (active, total)
- HTTP requests (method, path, status, duration)
"""
from __future__ import annotations

import time
import logging
import threading
from typing import Dict, Any

from prometheus_client import (
    Counter, Gauge, Histogram, Summary, Info, Enum,
    generate_latest, CONTENT_TYPE_LATEST, REGISTRY,
    CollectorRegistry, multiprocess,
)

logger = logging.getLogger(__name__)

# ── System Metrics ────────────────────────────────────────────────────

SYSTEM_UPTIME = Gauge(
    "soc_system_uptime_seconds",
    "SOC system uptime in seconds",
    ["version"],
)

SYSTEM_MEMORY = Gauge(
    "soc_system_memory_usage_bytes",
    "SOC system memory usage in bytes",
    ["type"],  # total, used, available
)

SYSTEM_CPU = Gauge(
    "soc_system_cpu_usage_percent",
    "SOC system CPU usage percentage",
)

# ── Alert Pipeline Metrics ────────────────────────────────────────────

ALERTS_RECEIVED = Counter(
    "soc_alerts_received_total",
    "Total number of alerts received by the pipeline",
    ["source"],
)

ALERTS_FILTERED = Counter(
    "soc_alerts_filtered_total",
    "Total number of alerts filtered out as noise",
    ["reason"],
)

ALERTS_ESCALATED = Counter(
    "soc_alerts_escalated_total",
    "Total number of alerts escalated to analysts",
    ["severity"],
)

ALERTS_SUPPRESSED = Counter(
    "soc_alerts_suppressed_total",
    "Total number of alerts suppressed as false positives",
)

ALERTS_ACTIVE = Gauge(
    "soc_alerts_active_count",
    "Number of currently active/unresolved alerts",
    ["severity"],
)

ALERT_PROCESSING_TIME = Histogram(
    "soc_alert_processing_duration_seconds",
    "Time spent processing alerts through the pipeline",
    buckets=[0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0],
)

# ── AI Model Metrics ──────────────────────────────────────────────────

AI_MODEL_ACCURACY = Gauge(
    "soc_ai_model_accuracy",
    "AI model accuracy score",
    ["model_name"],
)

AI_MODEL_PRECISION = Gauge(
    "soc_ai_model_precision",
    "AI model precision score",
    ["model_name"],
)

AI_MODEL_RECALL = Gauge(
    "soc_ai_model_recall",
    "AI model recall score",
    ["model_name"],
)

AI_MODEL_F1 = Gauge(
    "soc_ai_model_f1_score",
    "AI model F1 score",
    ["model_name"],
)

AI_INFERENCE_TIME = Histogram(
    "soc_ai_inference_duration_seconds",
    "AI model inference time in seconds",
    ["model_name"],
    buckets=[0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0],
)

AI_INFERENCE_TOTAL = Counter(
    "soc_ai_inferences_total",
    "Total number of AI inferences performed",
    ["model_name", "result"],
)

AI_TRAINING_SAMPLES = Gauge(
    "soc_ai_training_samples",
    "Number of samples used for model training",
    ["model_name"],
)

AI_DRIFT_SCORE = Gauge(
    "soc_ai_drift_score",
    "Model drift score (0 = no drift, 1 = significant drift)",
    ["model_name"],
)

# ── Network Monitoring Metrics ────────────────────────────────────────

PACKETS_CAPTURED = Counter(
    "soc_packets_captured_total",
    "Total number of network packets captured",
    ["interface"],
)

PACKETS_PER_SECOND = Gauge(
    "soc_packets_per_second",
    "Current packets per second capture rate",
)

THREATS_DETECTED = Counter(
    "soc_threats_detected_total",
    "Total number of threats detected",
    ["category", "severity"],
)

IPS_BLOCKED = Counter(
    "soc_ips_blocked_total",
    "Total number of IP addresses blocked",
    ["source"],  # manual, auto, threat_intel
)

DEVICES_MONITORED = Gauge(
    "soc_devices_monitored_count",
    "Number of devices currently monitored",
)

DEVICE_RISK_SCORE = Gauge(
    "soc_device_risk_score",
    "Risk score for a monitored device",
    ["device_ip"],
)

# ── Incident Response Metrics ─────────────────────────────────────────

INCIDENTS_CREATED = Counter(
    "soc_incidents_created_total",
    "Total number of incidents created",
    ["severity"],
)

INCIDENTS_CONTAINED = Counter(
    "soc_incidents_contained_total",
    "Total number of incidents contained",
)

INCIDENTS_RESOLVED = Counter(
    "soc_incidents_resolved_total",
    "Total number of incidents resolved",
)

INCIDENT_SLA_BREACH = Counter(
    "soc_incident_sla_breaches_total",
    "Total number of SLA breaches",
    ["severity"],
)

INCIDENT_RESPONSE_TIME = Histogram(
    "soc_incident_response_duration_seconds",
    "Time from incident creation to containment",
    buckets=[1, 5, 10, 30, 60, 120, 300, 600, 1800, 3600],
)

ACTIVE_INCIDENTS = Gauge(
    "soc_incidents_active_count",
    "Number of currently active incidents",
    ["severity"],
)

# ── Threat Hunting Metrics ────────────────────────────────────────────

HUNT_QUERIES_EXECUTED = Counter(
    "soc_hunt_queries_executed_total",
    "Total number of threat hunting queries executed",
)

HUNT_EVENTS_SCANNED = Counter(
    "soc_hunt_events_scanned_total",
    "Total number of events scanned by threat hunts",
)

HUNT_ANOMALIES_FOUND = Counter(
    "soc_hunt_anomalies_found_total",
    "Total number of anomalies found by threat hunts",
)

HUNT_EXECUTION_TIME = Histogram(
    "soc_hunt_execution_duration_seconds",
    "Time spent executing threat hunting queries",
    buckets=[0.01, 0.05, 0.1, 0.5, 1.0, 5.0, 10.0, 30.0],
)

# ── Playbook Metrics ──────────────────────────────────────────────────

PLAYBOOKS_EXECUTED = Counter(
    "soc_playbooks_executed_total",
    "Total number of playbooks executed",
    ["playbook_id", "status"],
)

PLAYBOOK_STEP_DURATION = Histogram(
    "soc_playbook_step_duration_seconds",
    "Time spent executing playbook steps",
    ["action"],
    buckets=[0.1, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0],
)

# ── WebSocket Metrics ─────────────────────────────────────────────────

WS_CONNECTIONS_ACTIVE = Gauge(
    "soc_websocket_connections_active",
    "Number of active WebSocket connections",
)

WS_MESSAGES_SENT = Counter(
    "soc_websocket_messages_sent_total",
    "Total WebSocket messages sent",
    ["event_type"],
)

WS_MESSAGES_RECEIVED = Counter(
    "soc_websocket_messages_received_total",
    "Total WebSocket messages received",
    ["event_type"],
)

# ── HTTP Request Metrics ──────────────────────────────────────────────

HTTP_REQUESTS = Counter(
    "soc_http_requests_total",
    "Total HTTP requests",
    ["method", "path", "status"],
)

HTTP_REQUEST_DURATION = Histogram(
    "soc_http_request_duration_seconds",
    "HTTP request duration in seconds",
    ["method", "path"],
    buckets=[0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0],
)

# ── Compliance Metrics ────────────────────────────────────────────────

COMPLIANCE_SCORE = Gauge(
    "soc_compliance_score",
    "Compliance score for a framework",
    ["framework"],
)

COMPLIANCE_CONTROLS = Gauge(
    "soc_compliance_controls_total",
    "Number of controls in a framework",
    ["framework", "status"],  # passing, failing, partial
)

# ── Trust Score Metrics ───────────────────────────────────────────────

TRUST_SCORE = Gauge(
    "soc_analyst_trust_score",
    "Current analyst trust score",
)

TRUST_AGREEMENT_RATE = Gauge(
    "soc_analyst_agreement_rate",
    "Analyst agreement rate with AI decisions",
)

TRUST_FEEDBACK_TOTAL = Counter(
    "soc_analyst_feedback_total",
    "Total analyst feedback entries",
    ["verdict"],  # true_positive, false_positive
)


class SOCMetricsCollector:
    """
    Centralized metrics collector for the SOC system.
    Collects metrics from all subsystems and exports in Prometheus format.
    """

    def __init__(self):
        self._lock = threading.Lock()
        self._start_time = time.time()
        self._initialized = False

    def initialize(self):
        """Initialize metrics with baseline values."""
        if self._initialized:
            return
        self._initialized = True

        import os
        SYSTEM_UPTIME.labels(version="2.1.0").set(0)
        logger.info("Prometheus metrics collector initialized")

    def update_uptime(self):
        """Update system uptime gauge."""
        uptime = time.time() - self._start_time
        SYSTEM_UPTIME.labels(version="2.1.0").set(uptime)

    def update_system_resources(self):
        """Update system resource metrics."""
        try:
            import psutil
            mem = psutil.virtual_memory()
            SYSTEM_MEMORY.labels(type="total").set(mem.total)
            SYSTEM_MEMORY.labels(type="used").set(mem.used)
            SYSTEM_MEMORY.labels(type="available").set(mem.available)
            SYSTEM_CPU.set(mem.percent)
        except ImportError:
            pass

    def record_alert_received(self, source: str = "unknown"):
        ALERTS_RECEIVED.labels(source=source).inc()

    def record_alert_filtered(self, reason: str = "noise"):
        ALERTS_FILTERED.labels(reason=reason).inc()

    def record_alert_escalated(self, severity: str = "medium"):
        ALERTS_ESCALATED.labels(severity=severity).inc()

    def record_threat_detected(self, category: str = "unknown", severity: str = "medium"):
        THREATS_DETECTED.labels(category=category, severity=severity).inc()

    def record_ip_blocked(self, source: str = "auto"):
        IPS_BLOCKED.labels(source=source).inc()

    def record_incident_created(self, severity: str = "medium"):
        INCIDENTS_CREATED.labels(severity=severity).inc()

    def record_incident_contained(self):
        INCIDENTS_CONTAINED.inc()

    def record_incident_resolved(self):
        INCIDENTS_RESOLVED.inc()

    def record_sla_breach(self, severity: str = "high"):
        INCIDENT_SLA_BREACH.labels(severity=severity).inc()

    def record_hunt_query(self):
        HUNT_QUERIES_EXECUTED.inc()

    def record_hunt_events(self, count: int):
        HUNT_EVENTS_SCANNED.inc(count)

    def record_hunt_anomaly(self):
        HUNT_ANOMALIES_FOUND.inc()

    def record_playbook_execution(self, playbook_id: str, status: str):
        PLAYBOOKS_EXECUTED.labels(playbook_id=playbook_id, status=status).inc()

    def record_ws_connection(self):
        WS_CONNECTIONS_ACTIVE.inc()

    def record_ws_disconnect(self):
        WS_CONNECTIONS_ACTIVE.dec()

    def record_ws_message_sent(self, event_type: str = "unknown"):
        WS_MESSAGES_SENT.labels(event_type=event_type).inc()

    def update_ai_model_metrics(self, model_name: str, metrics: Dict[str, float]):
        """Update AI model performance metrics."""
        if "accuracy" in metrics:
            AI_MODEL_ACCURACY.labels(model_name=model_name).set(metrics["accuracy"])
        if "precision" in metrics:
            AI_MODEL_PRECISION.labels(model_name=model_name).set(metrics["precision"])
        if "recall" in metrics:
            AI_MODEL_RECALL.labels(model_name=model_name).set(metrics["recall"])
        if "f1" in metrics:
            AI_MODEL_F1.labels(model_name=model_name).set(metrics["f1"])
        if "drift" in metrics:
            AI_DRIFT_SCORE.labels(model_name=model_name).set(metrics["drift"])

    def update_compliance_score(self, framework: str, score: float):
        COMPLIANCE_SCORE.labels(framework=framework).set(score)

    def update_trust_score(self, score: float, agreement_rate: float):
        TRUST_SCORE.set(score)
        TRUST_AGREEMENT_RATE.set(agreement_rate)

    def update_active_incidents(self, by_severity: Dict[str, int]):
        for sev, count in by_severity.items():
            ACTIVE_INCIDENTS.labels(severity=sev).set(count)

    def update_devices_monitored(self, count: int):
        DEVICES_MONITORED.set(count)

    def update_packets_per_second(self, pps: float):
        PACKETS_PER_SECOND.set(pps)

    def collect_from_subsystems(self):
        """Collect metrics from all subsystems."""
        self.update_uptime()
        self.update_system_resources()

        try:
            from src.network.watchdog import get_watchdog
            wd = get_watchdog()
            devices = wd.get_devices()
            self.update_devices_monitored(len(devices))
        except Exception:
            pass

        try:
            from src.automation.playbook_engine import playbook_engine
            playbook_engine.initialize()
            stats = playbook_engine.get_stats()
            # Update active incidents from incident response
        except Exception:
            pass


# Singleton
metrics_collector = SOCMetricsCollector()
