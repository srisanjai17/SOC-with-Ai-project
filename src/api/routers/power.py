"""
Power Features API Router
Endpoints for live feed, incident response, and forensics
"""
from __future__ import annotations

import time
from fastapi import APIRouter, Request, Query
from fastapi.responses import JSONResponse

from src.api.shared import auth_manager, logger

power_router = APIRouter(prefix="/api/power", tags=["Power Features"])


#  Live Feed Endpoints 

@power_router.get("/feed/stats", summary="Get live feed statistics")
async def feed_stats(request: Request):
    """Get live feed engine statistics."""
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    from src.intelligence.live_feed import live_feed_engine
    return live_feed_engine.get_stats()


@power_router.get("/feed/iocs", summary="List all IOCs")
async def list_iocs(request: Request, 
                   ioc_type: str = Query(None, description="Filter by IOC type"),
                   threat_level: str = Query(None, description="Filter by threat level")):
    """List all indicators of compromise."""
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    
    from src.intelligence.live_feed import live_feed_engine, IOCType, ThreatLevel
    ioc_type_enum = IOCType(ioc_type) if ioc_type else None
    threat_level_enum = ThreatLevel(threat_level) if threat_level else None
    iocs = live_feed_engine.get_all_iocs(ioc_type_enum, threat_level_enum)
    return {"iocs": [i.to_dict() for i in iocs], "total": len(iocs)}


@power_router.post("/feed/lookup", summary="Look up an IOC")
async def lookup_ioc(request: Request):
    """Look up an indicator of compromise."""
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    
    body = await request.json()
    value = body.get("value", "")
    ioc_type = body.get("ioc_type", "ip")
    
    from src.intelligence.live_feed import live_feed_engine, IOCType
    type_enum = IOCType(ioc_type)
    result = live_feed_engine.enrich(value, type_enum)
    return result


@power_router.post("/feed/add", summary="Add a new IOC")
async def add_ioc(request: Request):
    """Add a new indicator of compromise."""
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    
    body = await request.json()
    from src.intelligence.live_feed import live_feed_engine, IOC, IOCType, ThreatLevel, FeedSource
    
    ioc = IOC(
        value=body.get("value", ""),
        ioc_type=IOCType(body.get("ioc_type", "ip")),
        threat_level=ThreatLevel(body.get("threat_level", "medium")),
        source=FeedSource.MANUAL,
        confidence=body.get("confidence", 50),
        tags=body.get("tags", []),
        description=body.get("description", ""),
    )
    
    added = live_feed_engine.add_ioc(ioc)
    return {"added": added, "ioc": ioc.to_dict()}


#  Incident Response Endpoints 

@power_router.get("/incidents", summary="List all incidents")
async def list_incidents(request: Request,
                        severity: str = Query(None, description="Filter by severity"),
                        status: str = Query(None, description="Filter by status")):
    """List all security incidents."""
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    
    from src.automation.incident_response import incident_response_engine, IncidentSeverity, IncidentStatus
    sev_enum = IncidentSeverity(severity) if severity else None
    stat_enum = IncidentStatus(status) if status else None
    incidents = incident_response_engine.get_all_incidents(sev_enum, stat_enum)
    return {"incidents": [i.to_dict() for i in incidents], "total": len(incidents)}


@power_router.post("/incidents/create", summary="Create a new incident")
async def create_incident(request: Request):
    """Create a new security incident."""
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    
    body = await request.json()
    from src.automation.incident_response import incident_response_engine, IncidentSeverity
    
    incident = incident_response_engine.create_incident(
        title=body.get("title", "Security Incident"),
        severity=IncidentSeverity(body.get("severity", "P3_medium")),
        source_ip=body.get("source_ip", ""),
        destination_ip=body.get("destination_ip", ""),
        description=body.get("description", ""),
        mitre_tactic=body.get("mitre_tactic", ""),
        mitre_technique=body.get("mitre_technique", ""),
    )
    return incident.to_dict()


@power_router.get("/incidents/sla", summary="Get SLA status")
async def sla_status(request: Request):
    """Get SLA status for all incidents."""
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    
    from src.automation.incident_response import incident_response_engine
    return incident_response_engine.get_sla_status()


@power_router.get("/incidents/stats", summary="Get incident statistics")
async def incident_stats(request: Request):
    """Get incident response engine statistics."""
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    
    from src.automation.incident_response import incident_response_engine
    return incident_response_engine.get_stats()


@power_router.post("/incidents/{incident_id}/status", summary="Update incident status")
async def update_incident_status(incident_id: str, request: Request):
    """Update incident status."""
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    
    body = await request.json()
    from src.automation.incident_response import incident_response_engine, IncidentStatus
    
    status = IncidentStatus(body.get("status", "open"))
    updated = incident_response_engine.update_status(incident_id, status)
    return {"updated": updated, "incident_id": incident_id, "status": status.value}


#  Forensics Endpoints 

@power_router.get("/forensics/evidence", summary="List all evidence")
async def list_evidence(request: Request,
                       evidence_type: str = Query(None, description="Filter by evidence type")):
    """List all forensic evidence."""
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    
    from src.network.forensics import forensics_engine, EvidenceType
    type_enum = EvidenceType(evidence_type) if evidence_type else None
    evidence = forensics_engine.get_all_evidence(type_enum)
    return {"evidence": [e.to_dict() for e in evidence], "total": len(evidence)}


@power_router.post("/forensics/collect", summary="Collect forensic evidence")
async def collect_evidence(request: Request):
    """Collect forensic evidence."""
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    
    body = await request.json()
    from src.network.forensics import forensics_engine, EvidenceType
    
    evidence = forensics_engine.collect_evidence(
        evidence_type=EvidenceType(body.get("evidence_type", "packet_capture")),
        source=body.get("source", ""),
        description=body.get("description", ""),
        tags=body.get("tags", []),
    )
    return evidence.to_dict()


@power_router.get("/forensics/analyses", summary="List all analyses")
async def list_analyses(request: Request,
                       status: str = Query(None, description="Filter by status")):
    """List all forensic analyses."""
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    
    from src.network.forensics import forensics_engine, AnalysisStatus
    status_enum = AnalysisStatus(status) if status else None
    analyses = forensics_engine.get_all_analyses(status_enum)
    return {"analyses": [a.to_dict() for a in analyses], "total": len(analyses)}


@power_router.post("/forensics/analyze", summary="Start forensic analysis")
async def start_analysis(request: Request):
    """Start forensic analysis on evidence."""
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    
    body = await request.json()
    from src.network.forensics import forensics_engine
    
    analysis = forensics_engine.start_analysis(
        evidence_id=body.get("evidence_id", ""),
        analyst=auth_ctx.get("username", "analyst"),
    )
    if analysis:
        return analysis.to_dict()
    return JSONResponse({"error": "Evidence not found"}, status_code=404)


@power_router.get("/forensics/stats", summary="Get forensics statistics")
async def forensics_stats(request: Request):
    """Get forensics engine statistics."""
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    
    from src.network.forensics import forensics_engine
    return forensics_engine.get_stats()
