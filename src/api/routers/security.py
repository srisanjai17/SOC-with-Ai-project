"""Threat intelligence, response and platform-security endpoints.

Threat-intel lookups and enrichment, IOC feeds, kill chain simulation,
incident response, hunt queries, SOAR playbook execution, dashboard widgets
and persistent database queries.
"""
from __future__ import annotations

from fastapi import APIRouter

security_router = APIRouter(tags=['security'])

from src.api.shared import *


#  Threat Intelligence Feed Endpoints 

class FeedConfigRequest(BaseModel):
    feed_name: str
    api_key: str
    base_url: Optional[str] = ""


class IOCQueryRequest(BaseModel):
    ioc_type: str
    value: str


@security_router.get("/api/feeds", summary="List all threat intelligence feeds")
async def list_feeds(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return threat_feed_manager.get_stats()


@security_router.post("/api/feeds/configure", summary="Configure a threat feed with API key")
async def configure_feed(request: Request, body:FeedConfigRequest, FeedConfigureRequest):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx or not auth_manager.has_permission(auth_ctx, "configure"):
        return JSONResponse({"error": "Forbidden"}, status_code=403)
    result = threat_feed_manager.configure_feed(body.feed_name, body.api_key, body.base_url)
    if "error" in result:
        return JSONResponse(result, status_code=400)
    audit_logger.log(AuditAction.SIEM_CONFIG_CHANGED, auth_ctx["user_id"], auth_ctx["username"],
                     detail={"action": "feed_configured", "feed": body.feed_name})
    return result


@security_router.post("/api/feeds/{feed_name}/sync", summary="Sync IOCs from a threat feed")
async def sync_feed(feed_name: str, request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx or not auth_manager.has_permission(auth_ctx, "configure"):
        return JSONResponse({"error": "Forbidden"}, status_code=403)
    result = threat_feed_manager.sync_feed(feed_name)
    if "error" in result:
        return JSONResponse(result, status_code=404)
    return result


@security_router.post("/api/feeds/query", summary="Query IOCs across all feeds")
async def query_feeds(request: Request, body:IOCQueryRequest, FeedQueryRequest):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return threat_feed_manager.query_ioc(body.ioc_type, body.value)



#  SOAR Playbook Automation Endpoints 

@security_router.get("/api/soar/playbooks", summary="List all automation playbooks")
async def soar_list_playbooks(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    from src.automation.soar_engine import soar_engine
    return {"playbooks": soar_engine.get_playbooks()}


@security_router.get("/api/soar/playbooks/{playbook_id}", summary="Get a specific playbook")
async def soar_get_playbook(playbook_id: str, request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    from src.automation.soar_engine import soar_engine
    pb = soar_engine.get_playbook(playbook_id)
    if not pb:
        return JSONResponse({"error": "Playbook not found"}, status_code=404)
    return pb


@security_router.post("/api/soar/playbooks/{playbook_id}/toggle", summary="Enable/disable a playbook")
async def soar_toggle_playbook(request: Request, playbook_id: str, enabled: bool = True):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx or auth_ctx["role"].value not in ("admin", "analyst"):
        return JSONResponse({"error": "Insufficient permissions"}, status_code=403)
    from src.automation.soar_engine import soar_engine
    ok = soar_engine.toggle_playbook(playbook_id, enabled)

    # Audit trail: admin action
    audit_logger.log(
        AuditAction.PLAYBOOK_TOGGLED,
        detail={"playbook_id": playbook_id},
    )
    return {"status": "toggled" if ok else "not_found", "enabled": enabled}


@security_router.post("/api/soar/playbooks/{playbook_id}/execute", summary="Manually trigger a playbook")
async def soar_execute_playbook(playbook_id: str, request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx or auth_ctx["role"].value not in ("admin", "analyst"):
        return JSONResponse({"error": "Insufficient permissions"}, status_code=403)
    body = await request.json() if request.headers.get("content-type") == "application/json" else {}
    from src.automation.soar_engine import soar_engine
    execution = soar_engine.execute_manual(playbook_id, body)
    if not execution:
        return JSONResponse({"error": "Playbook not found"}, status_code=404)

    # Audit trail: admin action
    audit_logger.log(
        AuditAction.PLAYBOOK_EXECUTED,
        detail={"playbook_id": playbook_id},
    )
    return execution.to_dict()


@security_router.get("/api/soar/executions", summary="Get recent playbook executions")
async def soar_executions(request: Request, limit: int = 50):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    from src.automation.soar_engine import soar_engine
    return {"executions": soar_engine.get_executions(limit)}


@security_router.get("/api/soar/stats", summary="SOAR engine statistics")
async def soar_stats(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    from src.automation.soar_engine import soar_engine
    return soar_engine.get_stats()


@security_router.post("/api/soar/process", summary="Process an event through all playbooks")
async def soar_process_event(request: Request, body: SOARProcessRequest):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    body = await request.json()
    from src.automation.soar_engine import soar_engine
    executions = soar_engine.process_event(body)
    return {"executions": [e.to_dict() for e in executions], "count": len(executions)}



#  Threat Hunting Query Endpoints 

@security_router.post("/api/hunt/query", summary="Execute a threat hunting query")
async def hunt_query(request: Request, body: HuntQueryRequest):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    body = await request.json()
    query = body.get("query", "")
    if not query:
        return JSONResponse({"error": "query is required"}, status_code=400)
    from src.hunting.query_engine import threat_query_engine
    # Feed current alerts
    threat_query_engine.load_alerts(aggregator.feedback_loop.store.get_all() if hasattr(aggregator, 'feedback_loop') else [])
    result = threat_query_engine.execute(query)
    return result.to_dict()


@security_router.get("/api/hunt/saved", summary="Get saved threat hunting queries")
async def hunt_saved(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    from src.hunting.query_engine import threat_query_engine
    return {"queries": threat_query_engine.get_saved_queries()}


@security_router.get("/api/hunt/history", summary="Get query execution history")
async def hunt_history(request: Request, limit: int = 20):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    from src.hunting.query_engine import threat_query_engine
    return {"history": threat_query_engine.get_query_history(limit)}


@security_router.get("/api/hunt/stats", summary="Threat hunting engine statistics")
async def hunt_stats(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    from src.hunting.query_engine import threat_query_engine
    return threat_query_engine.get_stats()



#  Kill Chain Timeline Endpoints 

@security_router.get("/api/killchain/timeline", summary="Get attack timeline")
async def killchain_timeline(request: Request, limit: int = 100):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    from src.forensics.kill_chain_timeline import kill_chain_timeline
    return {"events": kill_chain_timeline.get_timeline(limit)}


@security_router.get("/api/killchain/paths", summary="Get attack paths through kill chain")
async def killchain_paths(request: Request, limit: int = 20):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    from src.forensics.kill_chain_timeline import kill_chain_timeline
    return {"paths": kill_chain_timeline.get_attack_paths(limit)}


@security_router.get("/api/killchain/stages", summary="Get kill chain stage summary")
async def killchain_stages(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    from src.forensics.kill_chain_timeline import kill_chain_timeline
    return {"stages": kill_chain_timeline.get_stage_summary()}


@security_router.get("/api/killchain/mitre", summary="Get MITRE ATT&CK techniques observed")
async def killchain_mitre(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    from src.forensics.kill_chain_timeline import kill_chain_timeline
    return {"techniques": kill_chain_timeline.get_mitre_matrix()}


@security_router.get("/api/killchain/stats", summary="Kill chain timeline statistics")
async def killchain_stats(request: Request):
    from src.forensics.kill_chain_timeline import kill_chain_timeline
    return kill_chain_timeline.get_stats()



#  Dashboard Widget Endpoints 

@security_router.get("/api/widgets", summary="Get all dashboard widgets")
async def widgets_list(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    from src.dashboard.widgets import widget_manager
    return {"widgets": widget_manager.get_widgets()}


@security_router.post("/api/widgets", summary="Create a new dashboard widget")
async def widgets_create(request: Request, body: WidgetCreateRequest):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx or auth_ctx["role"].value not in ("admin", "analyst"):
        return JSONResponse({"error": "Insufficient permissions"}, status_code=403)
    body = await request.json()
    from src.dashboard.widgets import widget_manager
    widget = widget_manager.create_widget(
        widget_type=body.get("widget_type", "metric"),
        title=body.get("title", "Untitled"),
        source=body.get("source", "alerts"),
        options=body.get("options", {}),
        position=body.get("position", {}),
    )
    return widget


@security_router.put("/api/widgets/{widget_id}", summary="Update a widget")
async def widgets_update(request: Request, widget_id: str, body: WidgetUpdateRequest):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx or auth_ctx["role"].value not in ("admin", "analyst"):
        return JSONResponse({"error": "Insufficient permissions"}, status_code=403)
    body = await request.json()
    from src.dashboard.widgets import widget_manager
    ok = widget_manager.update_widget(widget_id, **body)
    return {"status": "updated" if ok else "not_found"}


@security_router.delete("/api/widgets/{widget_id}", summary="Delete a widget")
async def widgets_delete(widget_id: str, request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx or auth_ctx["role"].value not in ("admin", "analyst"):
        return JSONResponse({"error": "Insufficient permissions"}, status_code=403)
    from src.dashboard.widgets import widget_manager
    ok = widget_manager.delete_widget(widget_id)
    return {"status": "deleted" if ok else "not_found"}


@security_router.get("/api/widgets/presets", summary="Get available widget presets")
async def widgets_presets(request: Request):
    from src.dashboard.widgets import widget_manager
    return {"presets": widget_manager.get_presets()}


@security_router.get("/api/widgets/stats", summary="Widget manager statistics")
async def widgets_stats(request: Request):
    from src.dashboard.widgets import widget_manager
    return widget_manager.get_stats()



#  Threat Intelligence Endpoints 

@security_router.get("/api/threat-intel/stats", summary="Threat intelligence engine stats")
async def threat_intel_stats(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return threat_intel.get_stats()


@security_router.post("/api/threat-intel/lookup", summary="Look up IP reputation")
async def threat_intel_lookup(request: Request, ip: str = ""):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    result = threat_intel.lookup_ip(ip)
    return {"ip": ip, "reputation": result}


@security_router.post("/api/threat-intel/enrich", summary="Enrich alert with threat intel")
async def enrich_alert(request: Request, alert_data: Optional[dict] = None):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    if not alert_data:
        return JSONResponse({"error": "alert_data required"}, status_code=400)
    ctx = threat_intel.enrich_alert(alert_data)
    return {
        "source_ip_reputation": ctx.source_ip_reputation,
        "mitre_techniques": [{"id": t["id"], "name": t["name"], "tactic": t["tactic"]} for t in ctx.mitre_techniques],
        "mitre_tactics": [{"name": t["name"], "color": t.get("color", "")} for t in ctx.mitre_tactics],
        "risk_factors": ctx.risk_factors,
        "enrichment_time_ms": ctx.enrichment_time_ms,
    }



#  Incident Responder Endpoints 

from src.network.incident_responder import IncidentResponder, IncidentSeverity
from src.network.kill_chain import KillChainSimulator, InlineSensor as _IKSensor, SensorMode as _IKMode
from src.api.audit import audit_logger, AuditAction
from src.api.schemas import EnrichPacketRequest, FeedConfigureRequest, FeedQueryRequest, HuntQueryRequest, IncidentRespondRequest, KillChainRunRequest, SOARProcessRequest, WidgetCreateRequest, WidgetUpdateRequest
import logging
logger = logging.getLogger(__name__)

_incident_responder: Optional[IncidentResponder] = None
_kill_chain: Optional[KillChainSimulator] = None


def _get_responder() -> IncidentResponder:
    global _incident_responder
    if _incident_responder is None:
        _incident_responder = IncidentResponder()
    return _incident_responder


def _get_kill_chain() -> KillChainSimulator:
    global _kill_chain
    if _kill_chain is None:
        _kill_chain = KillChainSimulator(sensor=_get_sensor())
    return _kill_chain


@security_router.post("/api/incident/respond", summary="Respond to a detected threat")
async def incident_respond(request: Request, body: IncidentRespondRequest):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    body = await request.json()
    result = _get_responder().respond(body)
    _get_compliance().log(AuditEventType.INCIDENT_CREATED, "incident_responder", auth_ctx["username"], result)
    return result


@security_router.get("/api/incident/active", summary="Get all active incidents")
async def incident_active(request: Request, limit: int = 50):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return {"incidents": _get_responder().get_active_incidents(limit=limit)}


@security_router.get("/api/incident/history", summary="Get incident history")
async def incident_history(request: Request, limit: int = 100):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return {"incidents": _get_responder().get_incident_history(limit=limit)}


@security_router.get("/api/incident/blocked-ips", summary="Get all blocked IPs")
async def incident_blocked_ips(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return _get_responder().get_blocked_ips()


@security_router.get("/api/incident/stats", summary="Get incident responder statistics")
async def incident_stats(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return _get_responder().get_stats()


@security_router.get("/api/incident/{incident_id}", summary="Get specific incident details")
async def incident_detail(request: Request, incident_id: str):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    result = _get_responder().get_incident(incident_id)
    if not result:
        return JSONResponse({"error": "Incident not found"}, status_code=404)
    return result


@security_router.post("/api/incident/{incident_id}/close", summary="Close an incident")
async def incident_close(request: Request, incident_id: str):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    body = await request.json()
    return _get_responder().close_incident(incident_id, body.get("resolution", "resolved"))



#  Kill Chain Simulator Endpoints 

@security_router.post("/api/killchain/run", summary="Run a full kill chain attack campaign")
async def killchain_run(request: Request,
                       attacker_ip: str = "192.168.1.100",
                       target_ip: str = "10.0.1.1"):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    campaign = _get_kill_chain().run_campaign(attacker_ip=attacker_ip, target_ip=target_ip)
    _get_compliance().log(AuditEventType.ACTION_TAKEN, "kill_chain_simulator", auth_ctx["username"], {
        "campaign_id": campaign.campaign_id,
        "total_packets": campaign.total_packets,
        "overall_detection_rate": campaign.overall_detection_rate,
    })
    return campaign.to_dict()


@security_router.get("/api/killchain/campaigns", summary="Get recent kill chain campaigns")
async def killchain_campaigns(request: Request, limit: int = 10):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return {"campaigns": _get_kill_chain().get_campaigns(limit=limit)}



#  Persistent Database Endpoints 

@security_router.get("/api/db/alerts", summary="Query persisted alerts with filtering and pagination")
async def db_get_alerts(
    request: Request,
    limit: int = 50,
    offset: int = 0,
    severity: str = "",
    action: str = "",
    source_ip: str = "",
    search: str = "",
    order_by: str = "composite_score DESC",
):
    """Query alerts from the persistent SQLite database with filtering, search, and pagination."""
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    if not auth_manager.has_permission(auth_ctx, "view_metrics"):
        return JSONResponse({"error": "Insufficient permissions"}, status_code=403)
    return db.get_alerts(
        limit=min(limit, 500),
        offset=offset,
        severity=severity,
        action=action,
        source_ip=source_ip,
        search=search,
        order_by=order_by,
    )


@security_router.get("/api/db/alert-stats", summary="Get persistent alert statistics")
async def db_alert_stats(request: Request):
    """Get alert statistics from the database (by severity, action, source, avg score)."""
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return db.get_alert_stats()


@security_router.get("/api/db/traffic", summary="Query persisted traffic logs")
async def db_get_traffic(
    request: Request,
    limit: int = 100,
    threats_only: bool = False,
):
    """Get traffic log entries from the database."""
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return {"logs": db.get_traffic_logs(limit=min(limit, 1000), threats_only=threats_only)}


@security_router.get("/api/db/file-scans", summary="Query persisted file scan results")
async def db_get_file_scans(
    request: Request,
    limit: int = 50,
    verdict: str = "",
):
    """Get file scan results from the database."""
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return {"scans": db.get_file_scans(limit=min(limit, 500), verdict=verdict)}


@security_router.get("/api/db/incidents", summary="Query persisted incidents")
async def db_get_incidents(
    request: Request,
    limit: int = 50,
    status: str = "",
):
    """Get incidents from the database."""
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return {"incidents": db.get_incidents(limit=min(limit, 500), status=status)}


@security_router.get("/api/db/audit", summary="Query persisted audit log")
async def db_get_audit(
    request: Request,
    limit: int = 100,
):
    """Get audit log entries from the database."""
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    if not auth_manager.has_permission(auth_ctx, "view_audit_log"):
        return JSONResponse({"error": "Insufficient permissions"}, status_code=403)
    return {"entries": db.get_audit_log(limit=min(limit, 1000))}


@security_router.get("/api/db/health", summary="Database health and row counts")
async def db_health(request: Request):
    """Check database health, file size, and row counts across all tables."""
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return db.get_health()


@security_router.get("/api/db/queue-stats", summary="Message queue statistics")
async def db_queue_stats(request: Request):
    """Get message queue backend statistics (topics, published, consumed, errors)."""
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return message_queue.get_stats()


@security_router.get("/api/db/export", summary="Export data as JSON")
async def db_export(
    request: Request,
    table: str = "alerts",
    limit: int = 1000,
    format: str = "json",
):
    """Export data from a table as JSON for download or external processing."""
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    if not auth_manager.has_permission(auth_ctx, "view_metrics"):
        return JSONResponse({"error": "Insufficient permissions"}, status_code=403)

    limit = min(limit, 10000)
    if table == "alerts":
        data = db.get_alerts(limit=limit)
    elif table == "traffic":
        data = {"logs": db.get_traffic_logs(limit=limit)}
    elif table == "file_scans":
        data = {"scans": db.get_file_scans(limit=limit)}
    elif table == "incidents":
        data = {"incidents": db.get_incidents(limit=limit)}
    elif table == "audit":
        data = {"entries": db.get_audit_log(limit=limit)}
    elif table == "feedback":
        data = db.get_feedback_stats()
    else:
        return safe_error_response(400, f"Unknown table: {table}")

    return JSONResponse(
        content=data,
        headers={
            "Content-Disposition": f'attachment; filename="soc_{table}_export.json"',
            "Content-Type": "application/json",
        },
    )



#  Threat intel IP/domain enrichment (restored from header) 
@security_router.get("/api/threat-intel/enrich-ip/{ip}", summary="Enrich an IP address")
async def enrich_ip(request: Request, ip: str):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    result = _get_threat_intel().enrich_ip(ip)
    _get_compliance().log(AuditEventType.THREAT_DETECTED, "threat_intel", auth_ctx["username"], {"ip": ip, "is_malicious": result.is_malicious})
    return result.to_dict()


@security_router.get("/api/threat-intel/enrich-domain/{domain}", summary="Enrich a domain")
async def enrich_domain(request: Request, domain: str):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return _get_threat_intel().enrich_domain(domain).to_dict()


@security_router.post("/api/threat-intel/enrich-packet", summary="Enrich a packet with full threat intel")
async def enrich_packet(request: Request, body: EnrichPacketRequest):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    body = await request.json()
    return _get_threat_intel().enrich_packet(body)


@security_router.post("/api/threat-intel/configure", summary="Configure a threat intel API key")
async def configure_feed(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    body = await request.json()
    return _get_threat_intel().configure_feed(body["source"], body["api_key"])


@security_router.post("/api/threat-intel/clear-cache", summary="Clear the enrichment cache")
async def clear_cache(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return _get_threat_intel().clear_cache()

