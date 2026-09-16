"""Threat Hunting and Automated Playbook API endpoints."""
from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
import time
import logging
from typing import Optional

from src.api.shared import auth_manager
from src.api.audit import audit_logger, AuditAction
from src.hunting.threat_hunter import threat_hunter
from src.automation.playbook_engine import playbook_engine

hunt_router = APIRouter(tags=['hunting'])
logger = logging.getLogger(__name__)

# Initialize engines
playbook_engine.initialize()


#  Threat Hunting Endpoints 


@hunt_router.get("/api/hunt/queries", summary="List saved hunting queries")
async def list_hunt_queries(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return {"queries": threat_hunter.get_queries()}


@hunt_router.post("/api/hunt/execute/{query_id}", summary="Execute a hunting query")
async def execute_hunt_query(query_id: str, request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    result = threat_hunter.execute_query(query_id)
    if not result:
        return JSONResponse({"error": "Query not found"}, status_code=404)
    audit_logger.log(AuditAction.ALERT_VIEWED, user_id=auth_ctx["user_id"],
                     username=auth_ctx["username"],
                     detail={"action": "threat_hunt", "query_id": query_id, "matches": result.events_matched})
    return result.to_dict()


@hunt_router.post("/api/hunt/custom", summary="Execute a custom hunting query")
async def custom_hunt_query(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    body = await request.json()
    query_text = body.get("query", "")
    if not query_text:
        return JSONResponse({"error": "query is required"}, status_code=400)
    result = threat_hunter.custom_query(query_text)
    return result.to_dict()


@hunt_router.get("/api/hunt/results", summary="Get recent hunt results")
async def hunt_results(request: Request, limit: int = 20):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return {"results": threat_hunter.get_recent_results(limit)}


@hunt_router.post("/api/hunt/seed", summary="Seed event store with demo data")
async def seed_hunt_events(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    import random
    events = []
    for i in range(200):
        src_ip = f"192.168.1.{random.randint(1, 200)}"
        dst_ip = f"10.0.{random.randint(0, 5)}.{random.randint(1, 254)}"
        dst_port = random.choice([80, 443, 22, 3389, 445, 4444, 5555, 6666, 8080, 8443])
        protocol = "TCP" if dst_port != 53 else "DNS"
        length = random.randint(64, 15000)
        threat_score = random.random()
        threat_cat = "normal"
        if threat_score > 0.8:
            threat_cat = "c2_beacon"
        elif threat_score > 0.6:
            threat_cat = "suspicious_conn"
        elif threat_score > 0.4:
            threat_cat = "malware"
        
        events.append({
            "src_ip": src_ip, "dst_ip": dst_ip, "src_port": random.randint(1024, 65535),
            "dst_port": dst_port, "protocol": protocol, "length": length,
            "threat_score": round(threat_score, 3), "threat_category": threat_cat,
            "timestamp": time.time() - random.randint(0, 86400),
        })
    
    threat_hunter.add_events(events)
    return {"status": "seeded", "events_added": len(events), "total_events": len(threat_hunter._event_store)}


#  Playbook Endpoints 


@hunt_router.get("/api/playbooks/stats", summary="Get playbook engine statistics")
async def playbook_stats(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return playbook_engine.get_stats()


@hunt_router.post("/api/playbooks/{playbook_id}/execute", summary="Execute a playbook")
async def execute_playbook(playbook_id: str, request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    if not auth_manager.has_permission(auth_ctx, "write"):
        return JSONResponse({"error": "Forbidden"}, status_code=403)
    body = await request.json() if request.headers.get("content-length", "0") != "0" else {}
    context = body.get("context", {})
    execution = playbook_engine.execute_playbook(playbook_id, triggered_by=auth_ctx["username"], context=context)
    if not execution:
        return JSONResponse({"error": "Playbook not found"}, status_code=404)
    audit_logger.log(AuditAction.PLAYBOOK_EXECUTED, user_id=auth_ctx["user_id"],
                     username=auth_ctx["username"],
                     detail={"playbook_id": playbook_id, "execution_id": execution.execution_id})
    return execution.to_dict()


@hunt_router.get("/api/playbooks/executions", summary="Get recent playbook executions")
async def playbook_executions(request: Request, limit: int = 50):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return {"executions": playbook_engine.get_executions(limit)}
