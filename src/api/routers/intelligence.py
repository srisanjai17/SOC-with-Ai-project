"""Threat Intelligence and Compliance API endpoints."""
from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
import time
import logging
from typing import Optional

from src.api.shared import auth_manager
from src.api.audit import audit_logger, AuditAction
from src.intelligence.threat_intel_engine import (
    threat_intel_engine, IOC, IOCType, ThreatLevel, Confidence,
)
from src.compliance.compliance_engine import compliance_engine

int_router = APIRouter(tags=['intelligence'])
logger = logging.getLogger(__name__)

# Initialize engines
threat_intel_engine.initialize()
compliance_engine.initialize()


#  IOC input coercion 
#  The write endpoint has been called with several body shapes: ``ioc``,
#  ``indicator`` or ``value`` for the indicator itself, short ("ip") or enum
#  ("ip_address") type spellings, and either a 0-1 confidence score or an enum
#  value. Normalise rather than reject, so one handler can serve them all.

_IOC_TYPE_ALIASES = {
    "ip": IOCType.IP_ADDRESS,
    "hash": IOCType.FILE_HASH_SHA256,
    "md5": IOCType.FILE_HASH_MD5,
    "sha1": IOCType.FILE_HASH_SHA1,
    "sha256": IOCType.FILE_HASH_SHA256,
}


def _coerce_ioc_type(raw) -> IOCType:
    """Accept an enum value, a short alias ("ip"), else default to IP_ADDRESS."""
    key = str(raw or "").strip().lower()
    if key in _IOC_TYPE_ALIASES:
        return _IOC_TYPE_ALIASES[key]
    try:
        return IOCType(key)
    except ValueError:
        return IOCType.IP_ADDRESS


def _coerce_threat_level(raw) -> ThreatLevel:
    """Accept 0-5, a number as text, or a level name ("high")."""
    if isinstance(raw, str) and not raw.strip().isdigit():
        try:
            return ThreatLevel[raw.strip().upper()]
        except KeyError:
            return ThreatLevel.UNKNOWN
    try:
        return ThreatLevel(int(raw))
    except (TypeError, ValueError):
        return ThreatLevel.UNKNOWN


def _coerce_confidence(raw) -> Confidence:
    """Accept an enum value, a name, or a 0-1 score (0.9 -> CONFIRMED)."""
    if isinstance(raw, str):
        text = raw.strip()
        if text.isdigit():
            raw = int(text)
        else:
            try:
                return Confidence[text.upper()]
            except KeyError:
                return Confidence.UNVERIFIED
    try:
        score = float(raw)
    except (TypeError, ValueError):
        return Confidence.UNVERIFIED
    if 0 < score <= 1:
        score *= 100
    return min(Confidence, key=lambda level: abs(level.value - score))


#  Threat Intelligence Endpoints 

@int_router.get("/api/threat-intel/iocs", summary="List IOCs with filtering")
async def list_iocs(request: Request, limit: int = 100, ioc_type: Optional[str] = None, min_level: int = 0):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return {"iocs": threat_intel_engine.get_iocs(limit=limit, ioc_type=ioc_type, min_threat_level=min_level)}


@int_router.post("/api/threat-intel/iocs", summary="Add an IOC to the database")
async def add_ioc(request: Request):
    """Add one indicator to the same store ``list_iocs`` reads.

    This lives beside the list endpoint rather than in the security router so
    a single engine backs both: an IOC POSTed here is the IOC the dashboard
    ticker (``GET /api/threat-intel/iocs``) lists.
    """
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    if not auth_manager.has_permission(auth_ctx, "write"):
        return JSONResponse({"error": "Forbidden"}, status_code=403)

    body = await request.json()
    value = str(body.get("ioc", body.get("value", body.get("indicator", "")))).strip()
    if not value:
        return JSONResponse({"error": "value is required"}, status_code=400)

    try:
        ioc = IOC(
            value=value,
            ioc_type=_coerce_ioc_type(body.get("ioc_type", body.get("type"))),
            threat_level=_coerce_threat_level(body.get("threat_level")),
            confidence=_coerce_confidence(body.get("confidence")),
            source=str(body.get("source") or auth_ctx["username"]),
            tags=list(body.get("tags", [])),
            description=str(body.get("description", "")),
        )
        threat_intel_engine.add_ioc(ioc)
    except Exception as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)

    audit_logger.log(AuditAction.SIEM_CONFIG_CHANGED, user_id=auth_ctx["user_id"],
                     username=auth_ctx["username"],
                     detail={"action": "ioc_added", "value": value,
                             "type": ioc.ioc_type.value})
    return {"status": "added", "total_iocs": len(threat_intel_engine._iocs)}


@int_router.post("/api/threat-intel/import", summary="Bulk import IOCs")
async def bulk_import_iocs(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    if not auth_manager.has_permission(auth_ctx, "write"):
        return JSONResponse({"error": "Forbidden"}, status_code=403)
    body = await request.json()
    iocs = body.get("iocs", [])
    if not iocs:
        return JSONResponse({"error": "iocs array is required"}, status_code=400)
    result = threat_intel_engine.bulk_import(iocs)
    audit_logger.log(AuditAction.BATCH_IMPORTED, user_id=auth_ctx["user_id"],
                     username=auth_ctx["username"],
                     detail={"imported": result["imported"], "errors": result["errors"]})
    return result


@int_router.get("/api/threat-intel/actors", summary="List known threat actors")
async def list_threat_actors(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return {"actors": threat_intel_engine.get_threat_actors()}


@int_router.get("/api/threat-intel/feeds", summary="List threat intelligence feeds")
async def list_threat_feeds(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return {"feeds": threat_intel_engine.get_feeds()}


#  Compliance Endpoints 

@int_router.get("/api/compliance/stats", summary="Get overall compliance statistics")
async def compliance_stats(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return compliance_engine.get_stats()


@int_router.get("/api/compliance/summary", summary="Get compliance summaries for all frameworks")
async def compliance_summaries(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return compliance_engine.get_all_summaries()


@int_router.get("/api/compliance/controls", summary="List compliance controls")
async def list_compliance_controls(request: Request, framework: Optional[str] = None, status: Optional[str] = None):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return {"controls": compliance_engine.get_controls(framework=framework, status=status)}


@int_router.post("/api/compliance/controls/{control_id}/update", summary="Update a compliance control status")
async def update_control(control_id: str, request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    if not auth_manager.has_permission(auth_ctx, "write"):
        return JSONResponse({"error": "Forbidden"}, status_code=403)
    body = await request.json()
    status_val = body.get("status", "")
    evidence = body.get("evidence", [])
    if not status_val:
        return JSONResponse({"error": "status is required"}, status_code=400)
    success = compliance_engine.update_control(control_id, status_val, evidence)
    if not success:
        return JSONResponse({"error": "Control not found"}, status_code=404)
    audit_logger.log(AuditAction.COMPLIANCE_UPDATE, user_id=auth_ctx["user_id"],
                     username=auth_ctx["username"],
                     detail={"control_id": control_id, "new_status": status_val})
    return {"status": "updated", "control_id": control_id}


@int_router.get("/api/compliance/report/{framework}", summary="Generate a compliance report")
async def generate_compliance_report(framework: str, request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    report = compliance_engine.generate_report(framework)
    return report.to_dict()


@int_router.get("/api/compliance/frameworks", summary="List available compliance frameworks")
async def list_frameworks(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return {
        "frameworks": [
            {"id": "gdpr", "name": "General Data Protection Regulation", "region": "EU", "controls": 8},
            {"id": "hipaa", "name": "Health Insurance Portability and Accountability Act", "region": "US", "controls": 6},
            {"id": "soc2", "name": "SOC 2 Type II", "region": "Global", "controls": 9},
            {"id": "pci_dss", "name": "Payment Card Industry Data Security Standard", "region": "Global", "controls": 12},
        ]
    }
