"""
Monitoring API Router
Prometheus metrics endpoint and Grafana dashboard provisioning
"""
from __future__ import annotations

import time
import logging
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse

_start_time = time.time()
logger = logging.getLogger(__name__)
monitoring_router = APIRouter(prefix="/api/monitoring", tags=["Monitoring"])


@monitoring_router.get("/metrics", summary="Prometheus metrics endpoint")
async def prometheus_metrics():
    """Export all SOC metrics in Prometheus exposition format.

    Configure Prometheus to scrape this endpoint:
      scrape_configs:
        - job_name: 'soc'
          static_configs:
            - targets: ['localhost:8002']
          metrics_path: '/api/monitoring/metrics'
    """
    from prometheus_client import generate_latest, CONTENT_TYPE_LATEST
    from src.monitoring.prometheus_metrics import metrics_collector

    # Update live metrics before export
    metrics_collector.collect_from_subsystems()

    return HTMLResponse(
        content=generate_latest().decode("utf-8"),
        media_type=CONTENT_TYPE_LATEST,
    )


# The deep check is the comprehensive counterpart to the lightweight
# /api/dashboard/health probe, so it must cover the same critical subsystems.
# This tuple is the single source of truth: the response always contains exactly
# these probes, and the unit tests assert against it.
DEEP_HEALTH_PROBES = (
    "system",
    "database",
    "ai_classifier",
    "watchdog",
    "playbooks",
    "heatmap",
    "threat_intel",
)

# Error strings are surfaced in the payload, so keep them short enough to read.
_MAX_PROBE_ERROR = 200


def _probe_error(exc: Exception) -> dict:
    """Build the degraded payload for a probe that raised."""
    return {"status": "degraded", "error": str(exc)[:_MAX_PROBE_ERROR]}


@monitoring_router.get("/health/deep", summary="Deep health check with subsystem status")
async def deep_health(request: Request):
    """Comprehensive health check that probes all subsystems.

    Every probe is isolated: a subsystem that raises is reported as `degraded`
    with its error instead of failing the request. This endpoint must never
    return 5xx — a single broken dependency would otherwise make it look as
    though the monitoring stack itself is down, which is exactly when
    monitoring matters most.
    """
    import psutil
    checks = {}

    # 1. System resources
    try:
        mem = psutil.virtual_memory()
        checks["system"] = {
            "status": "healthy",
            "memory_percent": mem.percent,
            "cpu_percent": psutil.cpu_percent(interval=0.1),
            "uptime_seconds": int(time.time() - _start_time),
        }
    except Exception as e:
        checks["system"] = _probe_error(e)

    # 2. Database
    try:
        from src.db.database import db
        health = db.get_health()
        checks["database"] = {
            "status": "healthy",
            "size_mb": health.get("size_mb"),
        }
    except Exception as e:
        checks["database"] = _probe_error(e)

    # 3. AI models. The module exports the `traffic_classifier` singleton and
    # reports readiness as stats['trained'] — there is no `classifier` and no
    # `is_trained` attribute, both of which used to make this probe
    # permanently degraded.
    try:
        from src.ml.traffic_classifier import traffic_classifier
        stats = traffic_classifier.get_stats()
        checks["ai_classifier"] = {
            "status": "healthy",
            "trained": bool(stats.get("trained", False)),
        }
    except Exception as e:
        checks["ai_classifier"] = _probe_error(e)

    # 4. Watchdog. get_watchdog lives in src.api.shared (the watchdog module
    # only defines the NetworkWatchdog class), so the old import path failed
    # every single call.
    try:
        from src.api.shared import get_watchdog
        wd = get_watchdog()
        devices = wd.get_devices()
        checks["watchdog"] = {"status": "healthy", "devices": len(devices)}
    except Exception as e:
        checks["watchdog"] = _probe_error(e)

    # 5. Playbook engine
    try:
        from src.automation.playbook_engine import playbook_engine
        playbook_engine.initialize()
        stats = playbook_engine.get_stats()
        checks["playbooks"] = {"status": "healthy", "total": stats["total_playbooks"]}
    except Exception as e:
        checks["playbooks"] = _probe_error(e)

    # 6. Threat heatmap
    try:
        from src.network.heatmap import threat_heatmap
        summary = threat_heatmap.get_summary()
        checks["heatmap"] = {
            "status": "healthy",
            "total_events": summary.get("total_events", 0),
        }
    except Exception as e:
        checks["heatmap"] = _probe_error(e)

    # 7. Threat intel
    try:
        from src.intelligence.threat_intel_engine import threat_intel_engine
        iocs = threat_intel_engine.get_iocs(limit=1)
        checks["threat_intel"] = {"status": "healthy", "ioc_count": len(iocs)}
    except Exception as e:
        checks["threat_intel"] = _probe_error(e)

    # Overall status
    statuses = [c["status"] for c in checks.values()]
    if all(s == "healthy" for s in statuses):
        overall = "healthy"
    elif any(s == "unhealthy" for s in statuses):
        overall = "unhealthy"
    else:
        overall = "degraded"

    return {"status": overall, "checks": checks, "timestamp": time.time()}


@monitoring_router.get("/grafana/dashboards", summary="List available Grafana dashboards")
async def grafana_dashboards(request: Request):
    """List all available Grafana dashboard configurations."""
    import os
    dashboards = []
    dash_dir = os.path.join(os.path.dirname(__file__), "..", "..", "..", "grafana", "dashboards")
    if os.path.exists(dash_dir):
        for f in os.listdir(dash_dir):
            if f.endswith(".json"):
                path = os.path.join(dash_dir, f)
                with open(path, "r", encoding="utf-8") as fh:
                    import json
                    data = json.load(fh)
                dashboards.append({
                    "uid": data.get("uid", f.replace(".json", "")),
                    "title": data.get("title", f),
                    "panels": len(data.get("panels", [])),
                    "file": f,
                })
    return {"dashboards": dashboards, "count": len(dashboards)}


@monitoring_router.get("/grafana/provisioning", summary="Generate Grafana datasource provisioning")
async def grafana_datasource_yaml():
    """Return Grafana datasource provisioning YAML for Prometheus."""
    yaml_content = """apiVersion: 1
datasources:
  - name: SOC-Prometheus
    type: prometheus
    access: proxy
    url: http://localhost:9090
    isDefault: true
    editable: true
"""
    return HTMLResponse(content=yaml_content, media_type="text/yaml")


@monitoring_router.get("/summary", summary="Monitoring summary for dashboard")
async def monitoring_summary(request: Request):
    """Aggregated monitoring metrics for dashboard display."""
    from src.monitoring.prometheus_metrics import metrics_collector
    from prometheus_client import generate_latest

    metrics_collector.collect_from_subsystems()

    # Parse current metrics
    metrics_text = generate_latest().decode("utf-8")
    parsed = {}
    for line in metrics_text.split("\n"):
        if line.startswith("soc_") and not line.startswith("soc_#"):
            parts = line.split(" ", 1)
            if len(parts) == 2:
                try:
                    parsed[parts[0]] = float(parts[1])
                except ValueError:
                    pass

    return {
        "system": {
            "uptime_seconds": parsed.get("soc_system_uptime_seconds", 0),
            "memory_percent": parsed.get("soc_system_cpu_usage_percent", 0),
        },
        "alerts": {
            "received": parsed.get("soc_alerts_received_total", 0),
            "filtered": parsed.get("soc_alerts_filtered_total", 0),
            "escalated": parsed.get("soc_alerts_escalated_total", 0),
        },
        "ai_models": {
            "accuracy": parsed.get("soc_ai_model_accuracy", 0),
            "f1_score": parsed.get("soc_ai_model_f1_score", 0),
        },
        "network": {
            "devices_monitored": parsed.get("soc_devices_monitored_count", 0),
            "packets_per_second": parsed.get("soc_packets_per_second", 0),
            "threats_detected": parsed.get("soc_threats_detected_total", 0),
        },
        "incidents": {
            "active": parsed.get("soc_incidents_active_count", 0),
            "sla_breaches": parsed.get("soc_incident_sla_breaches_total", 0),
        },
        "trust_score": parsed.get("soc_analyst_trust_score", 0),
    }
