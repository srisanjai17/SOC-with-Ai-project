"""Reporting, analytics and scheduling endpoints.

Report generation and retrieval, SOC report comparisons, the report
scheduler, analytics aggregates and audit/compliance queries.
"""
from __future__ import annotations

from fastapi import APIRouter

reports_router = APIRouter(tags=['reports'])

from src.api.shared import *
from src.api.audit import audit_logger, AuditAction
from src.api.schemas import IngestParseRequest, ReportGenerateRequest, SOCReportCompareRequest, SOCReportRequest, SchedulerConfigureRequest, SchedulerEmailRequest, SchedulerRecipientRequest
import logging

logger = logging.getLogger(__name__)

#  Audit Logging Endpoints 

@reports_router.get("/api/audit", summary="Query audit log entries")
async def audit_query(
    request: Request,
    action: Optional[str] = None,
    severity: Optional[str] = None,
    user_id: Optional[str] = None,
    since: Optional[float] = None,
    limit: int = 100,
    offset: int = 0,
):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    if not auth_manager.has_permission(auth_ctx, "view_audit"):
        return JSONResponse({"error": "Forbidden"}, status_code=403)
    return audit_logger.query(
        action=action, severity=severity, user_id=user_id,
        since=since, limit=limit, offset=offset,
    )


@reports_router.get("/api/audit/stats", summary="Get audit statistics")
async def audit_stats(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    if not auth_manager.has_permission(auth_ctx, "view_audit"):
        return JSONResponse({"error": "Forbidden"}, status_code=403)
    return audit_logger.get_stats()


@reports_router.get("/api/audit/compliance", summary="Generate compliance report")
async def audit_compliance(request: Request, days: int = 30):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    if not auth_manager.has_permission(auth_ctx, "view_audit"):
        return JSONResponse({"error": "Forbidden"}, status_code=403)
    since = time.time() - (days * 86400)
    return audit_logger.export_compliance_report(since)



#  Analytics Endpoints 

@reports_router.get("/api/analytics/metrics", summary="Get operational metrics (MTTR, FP rate, SLA)")
async def analytics_metrics(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return soc_analytics.get_operational_metrics()


@reports_router.get("/api/analytics/trends", summary="Get daily trend data for charts")
async def analytics_trends(request: Request, days: int = 7):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return soc_analytics.get_trend_data(days)


@reports_router.get("/api/analytics/heatmap", summary="Get hourly alert volume heatmap")
async def analytics_heatmap(request: Request, hours: int = 24):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return soc_analytics.get_hourly_heatmap(hours)



#  Report Generation Endpoints 

class ReportRequest(BaseModel):
    incident_id: str
    title: str
    severity: str = "medium"
    category: str = ""
    affected_assets: list[str] = []
    source_ips: list[str] = []
    mitre_techniques: list[str] = []


@reports_router.post("/api/reports", summary="Generate an incident report")
async def generate_report(body: ReportGenerateRequest, request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    if not auth_manager.has_permission(auth_ctx, "write"):
        return JSONResponse({"error": "Forbidden"}, status_code=403)

    username = auth_ctx["username"]
    report = report_generator.generate_incident_report(
        incident_id=body.incident_id,
        title=body.title,
        severity=body.severity,
        category=body.category,
        affected_assets=body.affected_assets,
        source_ips=body.source_ips,
        mitre_techniques=body.mitre_techniques,
        generated_by=username,
    )

    audit_logger.log(
        AuditAction.INCIDENT_CREATED,
        user_id=auth_ctx["user_id"],
        username=username,
        ip_address=request.client.host if request.client else "",
        detail={"report_id": report.report_id, "title": body.title},
        resource_type="incident",
        resource_id=body.incident_id,
    )

    return report.to_dict()


@reports_router.get("/api/reports", summary="List generated reports")
async def list_reports(request: Request, limit: int = 50):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return {"reports": report_generator.list_reports(limit)}


@reports_router.get("/api/reports/{report_id}", summary="Get a specific report")
async def get_report(report_id: str, request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    report = report_generator.get_report(report_id)
    if not report:
        return JSONResponse({"error": "Report not found"}, status_code=404)
    return report.to_dict()


@reports_router.get("/api/reports/{report_id}/markdown", summary="Get report as Markdown")
async def get_report_markdown(report_id: str, request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    report = report_generator.get_report(report_id)
    if not report:
        return JSONResponse({"error": "Report not found"}, status_code=404)
    from fastapi.responses import PlainTextResponse
    return PlainTextResponse(report.to_markdown(), media_type="text/markdown")


@reports_router.get("/api/reports/executive/summary", summary="Generate executive summary")
async def executive_summary(request: Request, days: int = 7):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    if not auth_manager.has_permission(auth_ctx, "view_metrics"):
        return JSONResponse({"error": "Forbidden"}, status_code=403)
    return report_generator.generate_executive_summary(days, auth_ctx["username"])



#  SOC Comprehensive Report Endpoints 

@reports_router.post("/api/soc-reports/generate", summary="Generate a comprehensive SOC status report")
async def soc_generate_report(request: Request, body: Optional[SOCReportRequest] = None, report_type: str = "on_demand", period_hours: int = 24):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    if body is not None:
        report_type = body.report_type or report_type
        period_hours = body.period_hours if body.period_hours else period_hours
    type_periods = {"morning": 24, "weekly": 168, "audit": 720, "on_demand": period_hours}
    hours = type_periods.get(report_type, period_hours)
    report = soc_report_engine.generate_report(report_type=report_type, period_hours=hours)
    return report.to_dict()


@reports_router.get("/api/soc-reports/generate", summary="Quick generate a SOC report via GET")
async def soc_generate_report_get(request: Request, report_type: str = "on_demand", period_hours: int = 24):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    type_periods = {"morning": 24, "weekly": 168, "audit": 720, "on_demand": period_hours}
    hours = type_periods.get(report_type, period_hours)
    report = soc_report_engine.generate_report(report_type=report_type, period_hours=hours)
    return report.to_dict()


@reports_router.get("/api/soc-reports/html", summary="Generate and return a SOC report as HTML")
async def soc_report_html(request: Request, report_type: str = "on_demand", period_hours: int = 24):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    type_periods = {"morning": 24, "weekly": 168, "audit": 720, "on_demand": period_hours}
    hours = type_periods.get(report_type, period_hours)
    report = soc_report_engine.generate_report(report_type=report_type, period_hours=hours)
    html = soc_report_engine.generate_html_report(report)
    return HTMLResponse(content=html)


@reports_router.get("/api/soc-reports/history", summary="List previously generated SOC reports")
async def soc_report_history(request: Request, report_type: str = "", limit: int = 50):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return {"reports": soc_report_engine.get_history(report_type=report_type, limit=limit)}


@reports_router.get("/api/soc-reports/compare", summary="Compare two most recent reports and show deltas")
async def soc_report_compare(request: Request):
    """Compare the two most recent reports and return deltas for all metrics."""
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    report_a, report_b = soc_report_engine.get_latest_pair()
    if not report_a or not report_b:
        return JSONResponse({"error": "Need at least 2 reports to compare. Generate reports first."}, status_code=400)
    return soc_report_engine.compare_reports(report_a, report_b)


@reports_router.post("/api/soc-reports/compare", summary="Compare two specific reports by ID")
async def soc_report_compare_post(request: Request, body: SOCReportCompareRequest):
    """Compare two specific reports by their IDs."""
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    body = await request.json()
    report_a_id = body.get("report_a", "")
    report_b_id = body.get("report_b", "")
    if not report_a_id or not report_b_id:
        return JSONResponse({"error": "Both report_a and report_b IDs are required"}, status_code=400)

    def load_report(rid: str):
        from src.engine.soc_reports import SOCReport
        data = soc_report_engine.get_report_by_id(rid)
        if not data:
            return None
        return SOCReport(
            report_id=data["report_id"], report_type=data["report_type"],
            generated_at=data["generated_at"], generated_at_human=data["generated_at_human"],
            period_start=data.get("period_start", 0), period_end=data.get("period_end", 0),
            period_label=data.get("period_label", ""),
            system_status=data.get("sections", {}).get("system_status", {}),
            traffic_overview=data.get("sections", {}).get("traffic_overview", {}),
            alerts_threats=data.get("sections", {}).get("alerts_threats", {}),
            file_analysis=data.get("sections", {}).get("file_analysis", {}),
            ai_performance=data.get("sections", {}).get("ai_performance", {}),
            actions_taken=data.get("sections", {}).get("actions_taken", {}),
            executive_summary=data.get("executive_summary", ""),
            recommendations=data.get("recommendations", []),
        )

    ra = load_report(report_a_id)
    rb = load_report(report_b_id)
    if not ra:
        return JSONResponse({"error": f"Report {report_a_id} not found"}, status_code=404)
    if not rb:
        return JSONResponse({"error": f"Report {report_b_id} not found"}, status_code=404)
    return soc_report_engine.compare_reports(ra, rb)


@reports_router.get("/api/soc-reports/compare/html", summary="Compare two reports and return HTML")
async def soc_report_compare_html(request: Request, report_a: str = "", report_b: str = ""):
    """Compare two reports and render the comparison as a styled HTML page."""
    from fastapi.responses import HTMLResponse
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)

    if report_a and report_b:
        def load_rid(rid):
            from src.engine.soc_reports import SOCReport
            data = soc_report_engine.get_report_by_id(rid)
            if not data:
                return None
            return SOCReport(
                report_id=data["report_id"], report_type=data["report_type"],
                generated_at=data["generated_at"], generated_at_human=data["generated_at_human"],
                period_start=data.get("period_start", 0), period_end=data.get("period_end", 0),
                period_label=data.get("period_label", ""),
                system_status=data.get("sections", {}).get("system_status", {}),
                traffic_overview=data.get("sections", {}).get("traffic_overview", {}),
                alerts_threats=data.get("sections", {}).get("alerts_threats", {}),
                file_analysis=data.get("sections", {}).get("file_analysis", {}),
                ai_performance=data.get("sections", {}).get("ai_performance", {}),
                actions_taken=data.get("sections", {}).get("actions_taken", {}),
                executive_summary=data.get("executive_summary", ""),
                recommendations=data.get("recommendations", []),
            )
        ra = load_rid(report_a)
        rb = load_rid(report_b)
    else:
        ra, rb = soc_report_engine.get_latest_pair()

    if not ra or not rb:
        return HTMLResponse(content="<h1>Need at least 2 reports to compare</h1>", status_code=400)

    cmp = soc_report_engine.compare_reports(ra, rb)
    html = _render_comparison_html(cmp)
    return HTMLResponse(content=html)


def _render_comparison_html(cmp: dict) -> str:
    """Render comparison data as a styled HTML page."""
    ra = cmp["report_a"]
    rb = cmp["report_b"]
    sections = cmp["sections"]

    def delta_cell(d):
        trend = d.get("trend", "unchanged")
        if trend == "up":
            color, arrow = "#ef4444", "&#9650;"
        elif trend == "down":
            color, arrow = "#22c55e", "&#9660;"
        else:
            color, arrow = "#94a3b8", "&#9644;"
        pct = d.get("pct", 0)
        sign = "+" if pct > 0 else ""
        return f'<td style="text-align:right;color:{color};font-weight:600">{arrow} {sign}{pct}%</td><td style="text-align:right;color:#94a3b8">{d["old"]} &rarr; {d["new"]}</td>'

    def section_table(title, metrics):
        rows = ""
        for name, d in metrics.items():
            label = name.replace("_", " ").title()
            rows += f'<tr><td>{label}</td>{delta_cell(d)}</tr>'
        return f'<div style="background:#1a1a2e;border:1px solid #333;border-radius:10px;padding:1.5rem;margin-bottom:1.5rem"><h2 style="color:#818cf8;font-size:1.1rem;margin-bottom:1rem;border-bottom:1px solid #333;padding-bottom:0.5rem">{title}</h2><table style="width:100%;border-collapse:collapse"><tr><th style="text-align:left;color:#818cf8;font-size:0.75rem;padding:6px 12px">METRIC</th><th style="text-align:right;color:#818cf8;font-size:0.75rem;padding:6px 12px">CHANGE</th><th style="text-align:right;color:#818cf8;font-size:0.75rem;padding:6px 12px">VALUES</th></tr>{rows}</table></div>'

    summary_lines = [f'<li>{l}</li>' for l in cmp.get("summary", "").split(chr(10)) if l.strip() and not l.startswith("#")]

    html = f'<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>SOC Report Comparison</title><style>*{{margin:0;padding:0;box-sizing:border-box}}body{{font-family:-apple-system,sans-serif;background:#0f0f1a;color:#e2e8f0;padding:2rem}}.container{{max-width:900px;margin:0 auto}}.header{{background:linear-gradient(135deg,#1a1a2e,#16213e);border-radius:12px;padding:2rem;margin-bottom:2rem;border:1px solid #333}}.header h1{{color:#818cf8;font-size:1.8rem;margin-bottom:0.5rem}}.header .meta{{color:#94a3b8;font-size:0.9rem}}.summary{{background:#1e293b;border-radius:8px;padding:1.5rem;margin-bottom:1.5rem;border-left:4px solid #818cf8}}.summary h2{{color:#818cf8;font-size:1.1rem;margin-bottom:0.8rem}}.summary li{{color:#e2e8f0;font-size:0.9rem;padding:3px 0;margin-left:1.2rem}}</style></head><body><div class="container"><div class="header"><h1>&#128200; Report Comparison</h1><div class="meta"><b>Baseline:</b> {ra["id"]} ({ra["generated"]}) &bull; <b>Current:</b> {rb["id"]} ({rb["generated"]})</div></div><div class="summary"><h2>&#128221; Summary</h2><ul>{''.join(summary_lines)}</ul></div>{section_table('&#128736; System Status', sections["system_status"])}{section_table('&#128200; Traffic Overview', sections["traffic_overview"])}{section_table('&#128680; Alerts & Threats', sections["alerts_threats"])}{section_table('&#128194; File Analysis', sections["file_analysis"])}{section_table('&#129302; AI Performance', sections["ai_performance"])}{section_table('&#9889; Actions Taken', sections["actions_taken"])}<div style="text-align:center;color:#64748b;font-size:0.8rem;margin-top:2rem;padding-top:1rem;border-top:1px solid #2a2a3e">SOC with AI &mdash; Report Comparison</div></div></body></html>'
    return html


@reports_router.get("/api/soc-reports/{report_id}", summary="Get a specific SOC report by ID")
async def soc_report_detail(report_id: str, request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    report = soc_report_engine.get_report_by_id(report_id)
    if not report:
        return JSONResponse({"error": "Report not found"}, status_code=404)
    return report


@reports_router.get("/api/soc-reports/{report_id}/html", summary="Get a specific SOC report as HTML")
async def soc_report_detail_html(report_id: str, request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    data = soc_report_engine.get_report_by_id(report_id)
    if not data:
        return JSONResponse({"error": "Report not found"}, status_code=404)
    from src.engine.soc_reports import SOCReport
    report = SOCReport(
        report_id=data["report_id"], report_type=data["report_type"],
        generated_at=data["generated_at"], generated_at_human=data["generated_at_human"],
        period_start=data.get("period_start", 0), period_end=data.get("period_end", 0),
        period_label=data.get("period_label", ""),
        system_status=data.get("sections", {}).get("system_status", {}),
        traffic_overview=data.get("sections", {}).get("traffic_overview", {}),
        alerts_threats=data.get("sections", {}).get("alerts_threats", {}),
        file_analysis=data.get("sections", {}).get("file_analysis", {}),
        ai_performance=data.get("sections", {}).get("ai_performance", {}),
        actions_taken=data.get("sections", {}).get("actions_taken", {}),
        executive_summary=data.get("executive_summary", ""),
        recommendations=data.get("recommendations", []),
    )
    html = soc_report_engine.generate_html_report(report)
    return HTMLResponse(content=html)


@reports_router.get("/api/soc-reports/{report_id}/pdf", summary="Download a specific SOC report as PDF")
async def soc_report_detail_pdf(report_id: str, request: Request):
    """Generate and return a PDF version of a previously generated report."""
    from fastapi.responses import Response
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    data = soc_report_engine.get_report_by_id(report_id)
    if not data:
        return JSONResponse({"error": "Report not found"}, status_code=404)
    from src.engine.soc_reports import SOCReport
    report = SOCReport(
        report_id=data["report_id"], report_type=data["report_type"],
        generated_at=data["generated_at"], generated_at_human=data["generated_at_human"],
        period_start=data.get("period_start", 0), period_end=data.get("period_end", 0),
        period_label=data.get("period_label", ""),
        system_status=data.get("sections", {}).get("system_status", {}),
        traffic_overview=data.get("sections", {}).get("traffic_overview", {}),
        alerts_threats=data.get("sections", {}).get("alerts_threats", {}),
        file_analysis=data.get("sections", {}).get("file_analysis", {}),
        ai_performance=data.get("sections", {}).get("ai_performance", {}),
        actions_taken=data.get("sections", {}).get("actions_taken", {}),
        executive_summary=data.get("executive_summary", ""),
        recommendations=data.get("recommendations", []),
    )
    try:
        pdf_bytes = soc_report_engine.generate_pdf_report(report)
    except ImportError as exc:
        logger.debug("Optional dependency not available: %s" % exc)
        return JSONResponse({"error": "reportlab not installed. Run: pip install reportlab"}, status_code=500)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{report_id}.pdf"'},
    )


@reports_router.get("/api/soc-reports/pdf/quick", summary="Generate and download a quick PDF report")
async def soc_report_quick_pdf(
    request: Request,
    report_type: str = "on_demand",
    period_hours: int = 24,
):
    """Generate a fresh report and return it as PDF in one step."""
    from fastapi.responses import Response
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    type_periods = {"morning": 24, "weekly": 168, "audit": 720, "on_demand": period_hours}
    hours = type_periods.get(report_type, period_hours)
    report = soc_report_engine.generate_report(report_type=report_type, period_hours=hours)
    try:
        pdf_bytes = soc_report_engine.generate_pdf_report(report)
    except ImportError as exc:
        logger.debug("Optional dependency not available: %s" % exc)
        return JSONResponse({"error": "reportlab not installed"}, status_code=500)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{report.report_id}.pdf"'},
    )




#  Report Scheduler Endpoints 

@reports_router.get("/api/scheduler/status", summary="Get report scheduler status")
async def scheduler_status(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return report_scheduler.get_status()


@reports_router.get("/api/scheduler/schedules", summary="List all report schedules")
async def scheduler_list(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return {"schedules": report_scheduler.list_schedules()}


@reports_router.get("/api/scheduler/schedule/{report_type}", summary="Get a specific schedule")
async def scheduler_get_schedule(report_type: str, request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    cfg = report_scheduler.get_schedule(report_type)
    if not cfg:
        return JSONResponse({"error": "Schedule not found"}, status_code=404)
    return cfg


@reports_router.post("/api/scheduler/configure", summary="Configure a report schedule")
async def scheduler_configure(request: Request, body: SchedulerConfigureRequest):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    if not auth_manager.has_permission(auth_ctx, "write"):
        return JSONResponse({"error": "Forbidden"}, status_code=403)
    body = await request.json()
    report_type = body.pop("report_type", "")
    if not report_type:
        return JSONResponse({"error": "report_type is required"}, status_code=400)
    result = report_scheduler.configure_schedule(report_type, body)
    audit_logger.log(AuditAction.SIEM_CONFIG_CHANGED, user_id=auth_ctx["user_id"], username=auth_ctx["username"], detail={"action": "configure_schedule", "report_type": report_type}, resource_type="scheduler", resource_id=report_type)
    return result


@reports_router.post("/api/scheduler/email", summary="Configure email SMTP settings")
async def scheduler_configure_email(request: Request, body: SchedulerEmailRequest):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    if not auth_manager.has_permission(auth_ctx, "write"):
        return JSONResponse({"error": "Forbidden"}, status_code=403)
    body = await request.json()
    result = report_scheduler.configure_email(body)
    audit_logger.log(AuditAction.SIEM_CONFIG_CHANGED, user_id=auth_ctx["user_id"], username=auth_ctx["username"], detail={"action": "configure_email"}, resource_type="scheduler", resource_id="email")
    return result


@reports_router.post("/api/scheduler/recipients", summary="Add a recipient to a report schedule")
async def scheduler_add_recipient(request: Request, body: SchedulerRecipientRequest):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    body = await request.json()
    report_type = body.get("report_type", "")
    email = body.get("email", "")
    if not report_type or not email:
        return JSONResponse({"error": "report_type and email are required"}, status_code=400)
    return report_scheduler.add_recipient(report_type, email)


@reports_router.post("/api/scheduler/recipients/remove", summary="Remove a recipient")
async def scheduler_remove_recipient(request: Request, body: SchedulerRecipientRequest):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    body = await request.json()
    report_type = body.get("report_type", "")
    email = body.get("email", "")
    if not report_type or not email:
        return JSONResponse({"error": "report_type and email are required"}, status_code=400)
    return report_scheduler.remove_recipient(report_type, email)


@reports_router.post("/api/scheduler/run/{report_type}", summary="Manually trigger a scheduled report now")
async def scheduler_run_now(report_type: str, request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    if not auth_manager.has_permission(auth_ctx, "write"):
        return JSONResponse({"error": "Forbidden"}, status_code=403)
    result = report_scheduler.run_now(report_type)
    audit_logger.log(AuditAction.SIEM_CONFIG_CHANGED, user_id=auth_ctx["user_id"], username=auth_ctx["username"], detail={"action": "run_now", "report_type": report_type}, resource_type="scheduler", resource_id=report_type)
    return result


@reports_router.post("/api/scheduler/start", summary="Start the report scheduler")
async def scheduler_start(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    if not auth_manager.has_permission(auth_ctx, "write"):
        return JSONResponse({"error": "Forbidden"}, status_code=403)
    report_scheduler.start()

    # Audit trail: admin action
    audit_logger.log(
        AuditAction.SYSTEM_START,
        detail={"component": "report_scheduler"},
    )
    return {"status": "started", "scheduler": report_scheduler.get_status()["running"]}


@reports_router.post("/api/scheduler/stop", summary="Stop the report scheduler")
async def scheduler_stop(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    if not auth_manager.has_permission(auth_ctx, "write"):
        return JSONResponse({"error": "Forbidden"}, status_code=403)
    report_scheduler.stop()

    # Audit trail: admin action
    audit_logger.log(
        AuditAction.SYSTEM_STOP,
        detail={"component": "report_scheduler"},
    )
    return {"status": "stopped"}



#  Log Parser Endpoints (Zeek / Suricata / CSV) 

@reports_router.post("/api/ingest/parse", summary="Parse network logs from Zeek/Suricata/CSV")
async def ingest_parse(request: Request, body: IngestParseRequest, fmt: str = "suricata"):
    """Ingest raw network logs and return parsed pipeline events."""
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)

    fmt_map = {
        "zeek_conn": LogFormat.ZEEK_CONN, "zeek_dns": LogFormat.ZEEK_DNS,
        "zeek_http": LogFormat.ZEEK_HTTP, "zeek_ssl": LogFormat.ZEEK_SSL,
        "zeek_notice": LogFormat.ZEEK_NOTICE, "suricata": LogFormat.SURICATA,
        "csv": LogFormat.CSV,
    }
    log_format = fmt_map.get(fmt)
    if not log_format:
        return JSONResponse({"error": f"Unknown format: {fmt}. Use: {list(fmt_map.keys())}"}, status_code=400)

    body = await request.json()
    lines = body.get("lines", [])
    if not lines:
        return JSONResponse({"error": "No lines provided"}, status_code=400)

    parsed = log_parser.parse_batch(lines, log_format)
    # Feed each parsed event through the attack pipeline
    pipeline_events = []
    for event in parsed:
        pe = attack_pipeline.process_packet(
            src_ip=event.src_ip, dst_ip=event.dst_ip,
            src_port=event.src_port, dst_port=event.dst_port,
            protocol=event.protocol, length=event.length,
            payload=event.to_payload(),
        )
        pipeline_events.append(pe.to_dict())

    return {
        "format": fmt, "total_lines": len(lines),
        "parsed_events": len(parsed),
        "pipeline_events": len(pipeline_events),
        "threats": [e for e in pipeline_events if e["threat_category"] != "normal"],
        "stats": log_parser.get_stats(),
    }


@reports_router.post("/api/ingest/sample", summary="Generate and parse sample logs")
async def ingest_sample(request: Request, fmt: str = "suricata", count: int = 50):
    """Generate sample logs and run them through the full pipeline."""
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)

    fmt_map = {
        "zeek_conn": LogFormat.ZEEK_CONN, "zeek_dns": LogFormat.ZEEK_DNS,
        "zeek_http": LogFormat.ZEEK_HTTP, "suricata": LogFormat.SURICATA,
    }
    log_format = fmt_map.get(fmt, LogFormat.SURICATA)
    count = InputValidator.validate_limit(count, default=50, max_val=500)

    sample_lines = log_parser.generate_sample_logs(count, log_format)
    parsed = log_parser.parse_batch(sample_lines, log_format)

    pipeline_events = []
    for event in parsed:
        pe = attack_pipeline.process_packet(
            src_ip=event.src_ip, dst_ip=event.dst_ip,
            src_port=event.src_port, dst_port=event.dst_port,
            protocol=event.protocol, length=event.length,
            payload=event.to_payload(),
        )
        pipeline_events.append(pe.to_dict())
        threat_heatmap.record_event(pe.to_dict())
        network_forensics.record_packet(pe.to_dict())

    threats = [e for e in pipeline_events if e["threat_category"] != "normal"]
    return {
        "format": fmt, "generated": len(sample_lines),
        "parsed": len(parsed), "pipeline_events": len(pipeline_events),
        "threats_detected": len(threats),
        "threats": threats[:20],
        "pipeline_stats": attack_pipeline.get_stats(),
    }


@reports_router.get("/api/ingest/formats", summary="Supported log formats")
async def ingest_formats(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return {
        "formats": [
            {"name": "suricata", "description": "Suricata eve.json (JSON per line)", "extensions": [".json", ".log"]},
            {"name": "zeek_conn", "description": "Zeek conn.log (tab-separated)", "extensions": [".log"]},
            {"name": "zeek_dns", "description": "Zeek dns.log (tab-separated)", "extensions": [".log"]},
            {"name": "zeek_http", "description": "Zeek http.log (tab-separated)", "extensions": [".log"]},
            {"name": "zeek_ssl", "description": "Zeek ssl.log (tab-separated)", "extensions": [".log"]},
            {"name": "zeek_notice", "description": "Zeek notice.log (tab-separated)", "extensions": [".log"]},
            {"name": "csv", "description": "CSV: timestamp,src_ip,dst_ip,src_port,dst_port,protocol,length", "extensions": [".csv"]},
        ],
    }


