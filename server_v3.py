"""
SOC with AI — Advanced launcher v3 (SOC-X pack)

    python server_v3.py                 # dev
    gunicorn -k uvicorn.workers.UvicornWorker -w 2 -b 0.0.0.0:8000 server_v3:app

Wires together:
  1. Your existing app            (src.api.routes:app)
  2. Aegis security hardening     (soc_security_enhancer.harden)
  3. Power Engine v2              (soc_powerup.attach_power)      -> /api/v2/*
  4. SOC-X advanced engines       (socx_engines.AdvancedEngine)   -> /api/x/detect/*
  5. SOC-X hunting + IOCs         (socx_hunting)                  -> /api/x/hunts, /api/x/iocs
  6. SOC-X active tools           (socx_tools)                    -> /api/x/scan, /api/x/ssl, /api/x/logs
  7. SOC-X case management                                        -> /api/x/cases/*
"""

from __future__ import annotations

import asyncio

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel

from src.api.routes import app as _app
from soc_security_enhancer import harden
from soc_powerup import attach_power

from socx_engines import AdvancedEngine
from socx_hunting import HuntEngine, extract_iocs
from socx_tools import PortScanner, SSLAnalyzer, LogParser, CaseManager

# ── build app ────────────────────────────────────────────────────
app = harden(_app)
attach_power(app)

ENGINES = AdvancedEngine()
HUNTS = HuntEngine()
SCANNER = PortScanner()
SSLX = SSLAnalyzer()
LOGP = LogParser()
CASES = CaseManager()

router = APIRouter(prefix="/api/x", tags=["socx"])


def _require_session(request: Request) -> bool:
    """Transport-level auth check. Swap in your real `require_auth`
    dependency from src.api.auth for hard enforcement."""
    if request.cookies.get("soc_session") or \
       request.headers.get("authorization", "").lower().startswith("bearer "):
        return True
    raise HTTPException(status_code=401, detail="authentication required")


# ── schemas ──────────────────────────────────────────────────────

class XEventIn(BaseModel):
    ts: float | None = None
    src_ip: str | None = None
    dst_ip: str | None = None
    dst_port: int | None = None
    dst_host: str | None = None
    user: str | None = None
    process: str | None = None
    parent_process: str | None = None
    apis: list[str] = []
    payload: str | None = None
    command: str | None = None
    event_type: str | None = None
    logon_type: str | None = None
    ntlm_hash: str | None = None
    share: str | None = None
    dns_qname: str | None = None
    dns_qtype: str | None = None
    dns_rcode: str | None = None
    dns_answers: list[str] = []
    dns_ttl: int | None = None
    ja3: str | None = None
    http_uri: str | None = None
    http_method: str | None = None
    http_status: int | None = None
    http_req_len: int | None = None
    http_resp_len: int | None = None
    service: str | None = None
    etype: str | None = None
    registry_key: str | None = None
    file_path: str | None = None
    message: str | None = None


class TextIn(BaseModel):
    text: str
    source: str = "manual"


class ScanIn(BaseModel):
    target: str
    ports: list[int] | None = None


class SSLIn(BaseModel):
    host: str
    port: int = 443


class LogIn(BaseModel):
    text: str
    kind: str = "syslog"   # syslog | auth | http | ndjson


class CaseIn(BaseModel):
    title: str
    severity: str = "medium"
    owner: str = "soc"
    tags: list[str] = []


class EvidenceIn(BaseModel):
    item: str


class TaskIn(BaseModel):
    title: str
    assignee: str = "unassigned"


class CloseIn(BaseModel):
    resolution: str


# ── detection endpoints ──────────────────────────────────────────

@router.post("/detect/event", dependencies=[Depends(_require_session)])
def detect_event(ev: XEventIn):
    d = ev.model_dump(exclude_none=True)
    HUNTS.add_event(d)
    return ENGINES.ingest(d)


@router.post("/detect/events", dependencies=[Depends(_require_session)])
def detect_events(evs: list[XEventIn]):
    results = []
    for ev in evs:
        d = ev.model_dump(exclude_none=True)
        HUNTS.add_event(d)
        results.append(ENGINES.ingest(d))
    flagged = [r for r in results if r["findings"]]
    return {"processed": len(results), "flagged": len(flagged),
            "max_risk": max((r["max_risk"] for r in results), default=0),
            "results": results if len(results) <= 50 else results[:50]}


@router.get("/detect/stats", dependencies=[Depends(_require_session)])
def detect_stats():
    return ENGINES.stats()


# ── hunting ──────────────────────────────────────────────────────

@router.post("/hunts/run", dependencies=[Depends(_require_session)])
def run_hunts():
    return HUNTS.run_all()


@router.get("/hunts/stats", dependencies=[Depends(_require_session)])
def hunt_stats():
    return HUNTS.stats()


# ── IOC extraction ───────────────────────────────────────────────

@router.post("/iocs/extract", dependencies=[Depends(_require_session)])
def iocs_extract(body: TextIn):
    return extract_iocs(body.text, body.source)


# ── active tools ─────────────────────────────────────────────────

@router.post("/scan", dependencies=[Depends(_require_session)])
async def scan_target(body: ScanIn):
    import ipaddress
    try:
        ipaddress.ip_address(body.target)
    except ValueError:
        pass  # allow hostnames too
    return await asyncio.to_thread(SCANNER.scan, body.target, body.ports)


@router.post("/ssl/analyze", dependencies=[Depends(_require_session)])
async def ssl_analyze(body: SSLIn):
    return await asyncio.to_thread(SSLX.analyze, body.host, body.port)


@router.post("/logs/parse", dependencies=[Depends(_require_session)])
def logs_parse(body: LogIn):
    if body.kind == "auth":
        return LOGP.parse_auth_log(body.text)
    if body.kind == "http":
        return LOGP.parse_http_access(body.text)
    if body.kind == "ndjson":
        return {"events": LOGP.parse_ndjson(body.text),
                "count": len(LOGP.parse_ndjson(body.text))}
    return {"events": LOGP.parse_syslog(body.text),
            "count": len(LOGP.parse_syslog(body.text))}


# ── case management ──────────────────────────────────────────────

@router.post("/cases", dependencies=[Depends(_require_session)])
def case_open(body: CaseIn):
    return CASES.open_case(body.title, body.severity, body.owner, body.tags)


@router.get("/cases", dependencies=[Depends(_require_session)])
def case_list(status: str | None = None):
    return CASES.list(status)


@router.get("/cases/{case_id}", dependencies=[Depends(_require_session)])
def case_get(case_id: str):
    c = CASES.get(case_id)
    if not c:
        raise HTTPException(status_code=404, detail="case not found")
    return c


@router.post("/cases/{case_id}/evidence", dependencies=[Depends(_require_session)])
def case_evidence(case_id: str, body: EvidenceIn, request: Request):
    actor = request.headers.get("x-analyst", "analyst")
    r = CASES.add_evidence(case_id, body.item, actor)
    if "error" in r:
        raise HTTPException(status_code=404, detail=r["error"])
    return r


@router.post("/cases/{case_id}/tasks", dependencies=[Depends(_require_session)])
def case_task(case_id: str, body: TaskIn):
    r = CASES.add_task(case_id, body.title, body.assignee)
    if "error" in r:
        raise HTTPException(status_code=404, detail=r["error"])
    return r


@router.post("/cases/{case_id}/close", dependencies=[Depends(_require_session)])
def case_close(case_id: str, body: CloseIn, request: Request):
    actor = request.headers.get("x-analyst", "analyst")
    r = CASES.close(case_id, actor, body.resolution)
    if "error" in r:
        raise HTTPException(status_code=404, detail=r["error"])
    return r


@router.get("/cases/{case_id}/report", dependencies=[Depends(_require_session)])
def case_report(case_id: str):
    r = CASES.export_report(case_id)
    if "error" in r:
        raise HTTPException(status_code=404, detail=r["error"])
    return r


app.include_router(router)
app.state.socx_engines = ENGINES
app.state.socx_hunts = HUNTS
app.state.socx_cases = CASES


def main():
    import argparse
    parser = argparse.ArgumentParser(description="SOC with AI (SOC-X advanced)")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--reload", action="store_true")
    args = parser.parse_args()

    import uvicorn
    print()
    print("  SOC with AI - Advanced (SOC-X)")
    print(f"   Dashboard: http://{args.host}:{args.port}/")
    print(f"   Power API: http://{args.host}:{args.port}/api/v2/engines")
    print(f"   SOC-X API: http://{args.host}:{args.port}/api/x/detect/stats")
    print()
    uvicorn.run("server_v3:app", host=args.host, port=args.port, reload=args.reload)


if __name__ == "__main__":
    main()
