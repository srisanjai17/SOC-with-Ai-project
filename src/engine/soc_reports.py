"""
SOC with AI — Comprehensive Reporting Engine

Generates actionable SOC reports by pulling live data from every subsystem:
  - Network watchdog (packets, devices, traffic flows)
  - AI models (Isolation Forest, Autoencoder, NLP, behavior)
  - Alert triage pipeline (suppressed, escalated, monitored)
  - File scanning (ClamAV/YARA)
  - Automated response (blocked IPs, quarantined devices)
  - Trust/feedback loop (analyst agreement, trust score)
  - Database (persisted alerts, incidents, audit log)

Report types:
  - MORNING  — quick overnight summary
  - WEEKLY   — trend analysis + week-over-week deltas
  - AUDIT    — compliance evidence with full event log
  - ON_DEMAND — snapshot of everything right now
"""

from __future__ import annotations

import json
import time
import threading
import logging
import os
from dataclasses import dataclass, field
from typing import Optional
from datetime import datetime, timezone

logger = logging.getLogger("soc.reports")


#  Report Data Structures 

@dataclass
class SOCReport:
    """A fully assembled SOC report with all sections."""
    report_id: str
    report_type: str          # morning | weekly | audit | on_demand
    generated_at: float
    generated_at_human: str
    period_start: float
    period_end: float
    period_label: str         # "Last 24 hours" / "Last 7 days" / etc.

    # Section 1 — System Status
    system_status: dict = field(default_factory=dict)

    # Section 2 — Traffic Overview
    traffic_overview: dict = field(default_factory=dict)

    # Section 3 — Alerts & Threats
    alerts_threats: dict = field(default_factory=dict)

    # Section 4 — File Analysis
    file_analysis: dict = field(default_factory=dict)

    # Section 5 — AI Performance
    ai_performance: dict = field(default_factory=dict)

    # Section 6 — Actions Taken
    actions_taken: dict = field(default_factory=dict)

    # Narrative
    executive_summary: str = ""
    recommendations: list = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "report_id": self.report_id,
            "report_type": self.report_type,
            "generated_at": self.generated_at,
            "generated_at_human": self.generated_at_human,
            "period_start": self.period_start,
            "period_end": self.period_end,
            "period_label": self.period_label,
            "sections": {
                "system_status": self.system_status,
                "traffic_overview": self.traffic_overview,
                "alerts_threats": self.alerts_threats,
                "file_analysis": self.file_analysis,
                "ai_performance": self.ai_performance,
                "actions_taken": self.actions_taken,
            },
            "executive_summary": self.executive_summary,
            "recommendations": self.recommendations,
        }


#  Scheduled Report Store 

class ReportHistory:
    """In-memory store of generated reports with disk persistence."""

    def __init__(self, persist_dir: str = ""):
        self._reports: list[dict] = []
        self._lock = threading.Lock()
        self._max_reports = 200
        self._counter = 0
        self._persist_dir = persist_dir or os.path.join(
            os.path.dirname(os.path.dirname(os.path.dirname(__file__))),
            "data", "reports"
        )
        os.makedirs(self._persist_dir, exist_ok=True)
        self._load_from_disk()

    def _load_from_disk(self):
        """Load persisted reports from disk on startup."""
        try:
            index_path = os.path.join(self._persist_dir, "index.json")
            if os.path.exists(index_path):
                with open(index_path, "r", encoding="utf-8") as f:
                    self._reports = json.load(f)
                    self._counter = len(self._reports)
                    logger.info(f"Loaded {len(self._reports)} reports from disk")
        except Exception as exc:
            logger.error(f"Failed to load reports from disk: {exc}")

    def _save_to_disk(self):
        """Persist reports index to disk."""
        try:
            index_path = os.path.join(self._persist_dir, "index.json")
            with open(index_path, "w", encoding="utf-8") as f:
                json.dump(self._reports[:self._max_reports], f, default=str, indent=2)
        except Exception as exc:
            logger.error(f"Failed to save reports to disk: {exc}")

    def add(self, report: SOCReport):
        with self._lock:
            self._counter += 1
            report_dict = report.to_dict()
            self._reports.insert(0, report_dict)
            if len(self._reports) > self._max_reports:
                self._reports = self._reports[:self._max_reports]
            # Persist individual report to its own file
            try:
                report_path = os.path.join(self._persist_dir, f"{report.report_id}.json")
                with open(report_path, "w", encoding="utf-8") as f:
                    json.dump(report_dict, f, default=str, indent=2)
            except Exception as exc:
                logger.error(f"Failed to persist report {report.report_id}: {exc}")
            self._save_to_disk()

    def list_reports(self, report_type: str = "", limit: int = 50) -> list[dict]:
        with self._lock:
            if report_type:
                filtered = [r for r in self._reports if r.get("report_type") == report_type]
            else:
                filtered = self._reports
            return filtered[:limit]

    def get_report(self, report_id: str) -> Optional[dict]:
        with self._lock:
            # Check in-memory first
            for r in self._reports:
                if r.get("report_id") == report_id:
                    return r
            # Fall back to disk
            try:
                report_path = os.path.join(self._persist_dir, f"{report_id}.json")
                if os.path.exists(report_path):
                    with open(report_path, "r", encoding="utf-8") as f:
                        return json.load(f)
            except Exception as exc:
                logger.error(f"Failed to load report {report_id} from disk: {exc}")
        return None

    def count(self) -> int:
        with self._lock:
            return len(self._reports)


#  Main Report Engine 

class SOCReportEngine:
    """Collects data from all subsystems and assembles SOC reports."""

    def __init__(self):
        self._history = ReportHistory()
        self._counter = 0
        # Lazy-loaded subsystems (set at runtime to avoid circular imports)
        self._watchdog = None
        self._aggregator = None
        self._db = None
        self._initialized = False

    def _init_subsystems(self):
        """Lazy-init to avoid circular imports at module load time."""
        if self._initialized:
            return
        try:
            from src.network.watchdog import NetworkWatchdog
            from src.network.self_defense import self_defense as _sd
            from src.db.database import db as _db
            self._self_defense = _sd
            self._db = _db
        except ImportError as exc:
            logger.debug("Optional dependency not available: %s" % exc)
        self._initialized = True

    def _get_watchdog(self):
        if self._watchdog is None:
            try:
                from src.network.watchdog import _watchdog_instance
                self._watchdog = _watchdog_instance
            except Exception as exc:
                logger.error(f"Error in soc_reports: {exc}")
                pass
        return self._watchdog

    def _get_aggregator(self):
        if self._aggregator is None:
            try:
                from src.engine.aggregator import TriageAggregator
                self._aggregator = TriageAggregator()
            except Exception as exc:
                logger.error(f"Error in soc_reports: {exc}")
                pass
        return self._aggregator

    #  Section Builders 

    def _build_system_status(self) -> dict:
        """Section 1: monitoring status, devices, interfaces."""
        self._init_subsystems()
        wd = self._get_watchdog()
        status = {
            "monitoring_active": False,
            "monitoring_mode": "stopped",
            "devices_connected": 0,
            "devices_online": 0,
            "devices_threat": 0,
            "devices_blocked": 0,
            "network_interface": "unknown",
            "uptime_seconds": 0,
            "database_status": "unknown",
            "database_size_mb": 0,
        }
        if wd:
            try:
                wd_stats = wd.get_stats()
                status["monitoring_active"] = wd_stats.get("running", False)
                status["monitoring_mode"] = wd_stats.get("mode", "stopped")
                status["devices_connected"] = wd_stats.get("devices_discovered", 0)
                status["devices_online"] = wd_stats.get("devices_online", 0)
                status["devices_threat"] = wd_stats.get("devices_threat", 0)
                status["devices_blocked"] = wd_stats.get("devices_blocked", 0)
                status["uptime_seconds"] = wd_stats.get("uptime_seconds", 0)
                status["network_interface"] = wd_stats.get("interface", "auto")
            except Exception as exc:
                logger.error(f"Error in soc_reports: {exc}")
                pass
        if self._db:
            try:
                health = self._db.get_health()
                status["database_status"] = health.get("status", "unknown")
                status["database_size_mb"] = health.get("size_mb", 0)
            except Exception as exc:
                logger.error(f"Error in soc_reports: {exc}")
                pass
        return status

    def _build_traffic_overview(self) -> dict:
        """Section 2: packets, bandwidth, top IPs, protocols."""
        self._init_subsystems()
        wd = self._get_watchdog()
        overview = {
            "total_packets": 0,
            "packets_per_second": 0.0,
            "total_bytes": 0,
            "bandwidth_mbps": 0.0,
            "top_senders": [],
            "top_receivers": [],
            "protocols": {},
            "active_flows": 0,
        }
        if wd:
            try:
                wd_stats = wd.get_stats()
                overview["total_packets"] = wd_stats.get("packets_captured", 0)
                overview["packets_per_second"] = wd_stats.get("packets_per_second", 0.0)
                overview["total_bytes"] = wd_stats.get("total_bytes", 0)
                # Calculate bandwidth
                uptime = max(wd_stats.get("uptime_seconds", 1), 0.001)
                overview["bandwidth_mbps"] = round(
                    (overview["total_bytes"] * 8) / (uptime * 1_000_000), 2
                )
            except Exception as exc:
                logger.error(f"Error in soc_reports: {exc}")
                pass
        # Top talkers from flows
        try:
            if wd and hasattr(wd, '_flows'):
                with wd._lock:
                    flows = dict(wd._flows)
                # Aggregate by src_ip
                src_bytes = {}
                dst_bytes = {}
                protocols = {}
                for flow_key, flow in flows.items():
                    src_ip = flow_key[0] if isinstance(flow_key, tuple) else str(flow_key)
                    dst_ip = flow_key[1] if isinstance(flow_key, tuple) and len(flow_key) > 1 else ""
                    b = getattr(flow, 'total_bytes', 0) or 0
                    proto = getattr(flow, 'protocol', 'unknown') or 'unknown'
                    src_bytes[src_ip] = src_bytes.get(src_ip, 0) + b
                    dst_bytes[dst_ip] = dst_bytes.get(dst_ip, 0) + b
                    protocols[proto] = protocols.get(proto, 0) + 1
                overview["top_senders"] = [
                    {"ip": ip, "bytes": b, "mb": round(b / 1_048_576, 2)}
                    for ip, b in sorted(src_bytes.items(), key=lambda x: -x[1])[:10]
                ]
                overview["top_receivers"] = [
                    {"ip": ip, "bytes": b, "mb": round(b / 1_048_576, 2)}
                    for ip, b in sorted(dst_bytes.items(), key=lambda x: -x[1])[:10]
                ]
                overview["protocols"] = protocols
                overview["active_flows"] = len(flows)
        except Exception as exc:
            logger.error(f"Error in soc_reports: {exc}")
            pass
        return overview

    def _build_alerts_threats(self) -> dict:
        """Section 3: alerts generated, suppressed, severity, threat types."""
        from src.engine.analytics import soc_analytics
        self._init_subsystems()
        data = {
            "total_alerts_received": 0,
            "alerts_kept": 0,
            "alerts_suppressed": 0,
            "suppression_rate": "0%",
            "by_severity": {"critical": 0, "high": 0, "medium": 0, "low": 0},
            "by_threat_type": {},
            "by_mitre_technique": {},
            "action_distribution": {},
        }
        try:
            metrics = soc_analytics.get_operational_metrics()
            data["total_alerts_received"] = metrics.get("total_received", 0)
            data["alerts_kept"] = metrics.get("total_kept", 0)
            data["alerts_suppressed"] = metrics.get("total_suppressed", 0)
            if data["total_alerts_received"] > 0:
                data["suppression_rate"] = f"{round(data['alerts_suppressed'] / max(data['total_alerts_received'], 1) * 100, 1)}%"
            data["by_severity"] = metrics.get("severity_distribution", data["by_severity"])
            data["action_distribution"] = metrics.get("action_distribution", {})
        except Exception as exc:
            logger.error(f"Error in soc_reports: {exc}")
            pass
        # DB-persisted alerts for richer breakdown
        if self._db:
            try:
                stats = self._db.get_alert_stats()
                if stats.get("total", 0) > data["total_alerts_received"]:
                    data["total_alerts_received"] = stats["total"]
                data["by_severity"] = stats.get("by_severity", data["by_severity"])
                data["action_distribution"] = stats.get("by_action", data["action_distribution"])
            except Exception as exc:
                logger.error(f"Error in soc_reports: {exc}")
                pass
        # Threat type breakdown from watchdog alerts
        wd = self._get_watchdog()
        if wd and hasattr(wd, '_alerts'):
            try:
                with wd._lock:
                    for alert in wd._alerts:
                        cat = getattr(alert, 'category', 'unknown') or 'unknown'
                        data["by_threat_type"][cat] = data["by_threat_type"].get(cat, 0) + 1
                        mitre = getattr(alert, 'mitre_technique', '') or ''
                        if mitre:
                            data["by_mitre_technique"][mitre] = data["by_mitre_technique"].get(mitre, 0) + 1
            except Exception as exc:
                logger.error(f"Error in soc_reports: {exc}")
                pass
        return data

    def _build_file_analysis(self) -> dict:
        """Section 4: files scanned, malicious, sender/receiver IPs."""
        data = {
            "files_scanned": 0,
            "malicious_detected": 0,
            "suspicious_detected": 0,
            "clean_files": 0,
            "flagged_transfers": [],
        }
        if self._db:
            try:
                scans = self._db.get_file_scans(limit=500)
                data["files_scanned"] = len(scans)
                for scan in scans:
                    v = scan.get("verdict", "unknown")
                    if v == "malicious":
                        data["malicious_detected"] += 1
                    elif v == "suspicious":
                        data["suspicious_detected"] += 1
                    else:
                        data["clean_files"] += 1
                    if v in ("malicious", "suspicious"):
                        data["flagged_transfers"].append({
                            "src_ip": scan.get("src_ip", ""),
                            "dst_ip": scan.get("dst_ip", ""),
                            "file_name": scan.get("file_name", ""),
                            "verdict": v,
                            "risk_score": scan.get("risk_score", 0),
                            "malware_type": scan.get("malware_type", "none"),
                        })
            except Exception as exc:
                logger.error(f"Error in soc_reports: {exc}")
                pass
        # Fallback: check file transfer scanner
        try:
            from src.network.file_transfer_scanner import FileTransferScanner
            # If DB is empty, check in-memory stats
            if data["files_scanned"] == 0:
                data["note"] = "No file scans recorded yet. Start live capture to enable file scanning."
        except ImportError as exc:
            logger.debug("Optional dependency not available: %s" % exc)
        return data

    def _build_ai_performance(self) -> dict:
        """Section 5: model status, accuracy, trust score, feedback stats."""
        self._init_subsystems()
        data = {
            "models": {},
            "accuracy_rate": 0.0,
            "trust_score": 0,
            "trust_level": "unknown",
            "feedback_signals": 0,
            "agreement_rate": 0.0,
            "explanation_quality": 0.0,
        }
        # Model status
        try:
            from src.ml.trainer import ModelTrainer
            trainer = ModelTrainer()
            status = trainer.get_status()
            for model_name, info in status.get("models", {}).items():
                data["models"][model_name] = {
                    "trained": info.get("is_trained", False),
                    "samples": info.get("training_samples", 0),
                    "accuracy": info.get("accuracy", 0),
                }
        except Exception as exc:
            logger.error(f"Error in soc_reports: {exc}")
            pass
        # Trust engine
        try:
            from src.engine.aggregator import TriageAggregator
            agg = TriageAggregator()
            trust = agg.adaptive_scorer.trust_engine
            trust_summary = trust.get_summary()
            data["trust_score"] = trust_summary.get("trust_score", 0)
            data["trust_level"] = trust_summary.get("level", "unknown")
            data["agreement_rate"] = trust_summary.get("agreement_rate", 0)
            data["feedback_signals"] = trust_summary.get("total_feedback", 0)
            data["explanation_quality"] = trust_summary.get("explanation_quality", 0)
        except Exception as exc:
            logger.error(f"Error in soc_reports: {exc}")
            pass
        # Feedback metrics
        if self._db:
            try:
                fb = self._db.get_feedback_stats()
                if fb.get("total", 0) > data["feedback_signals"]:
                    data["feedback_signals"] = fb["total"]
                    data["agreement_rate"] = fb.get("agreement_rate", 0)
            except Exception as exc:
                logger.error(f"Error in soc_reports: {exc}")
                pass
        # Model monitor metrics
        try:
            from src.ml.monitor import model_monitor
            metrics = model_monitor.get_metrics()
            data["accuracy_rate"] = metrics.get("ensemble_accuracy", 0)
        except Exception as exc:
            logger.error(f"Error in soc_reports: {exc}")
            pass
        return data

    def _build_actions_taken(self) -> dict:
        """Section 6: quarantined, blocked, firewall rules, analyst actions."""
        data = {
            "ips_blocked": 0,
            "devices_quarantined": 0,
            "firewall_rules_applied": 0,
            "analyst_actions": {"escalate": 0, "suppress": 0, "investigate": 0, "monitor": 0},
            "blocked_ips": [],
            "recent_actions": [],
        }
        # Self-defense engine
        try:
            from src.network.self_defense import self_defense
            sd_stats = self_defense.get_stats()
            data["ips_blocked"] = sd_stats.get("blocked_ips", 0)
            data["devices_quarantined"] = sd_stats.get("quarantined", 0)
            data["firewall_rules_applied"] = sd_stats.get("total_responses", 0)
            data["recent_actions"] = sd_stats.get("recent_actions", [])[:20]
        except Exception as exc:
            logger.error(f"Error in soc_reports: {exc}")
            pass
        # Watchdog blocked IPs
        wd = self._get_watchdog()
        if wd:
            try:
                blocked = wd.get_blocked_ips()
                data["blocked_ips"] = [
                    {"ip": b.get("ip", ""), "remaining": b.get("remaining_seconds", 0)}
                    for b in blocked
                ]
                data["ips_blocked"] = max(data["ips_blocked"], len(blocked))
            except Exception as exc:
                logger.error(f"Error in soc_reports: {exc}")
                pass
        # DB audit log for analyst actions
        if self._db:
            try:
                audit = self._db.get_audit_log(limit=200)
                for entry in audit:
                    action = entry.get("action", "")
                    if "ESCALAT" in action.upper():
                        data["analyst_actions"]["escalate"] += 1
                    elif "SUPPRESS" in action.upper():
                        data["analyst_actions"]["suppress"] += 1
                    elif "INVESTIGAT" in action.upper():
                        data["analyst_actions"]["investigate"] += 1
                    elif "FEEDBACK" in action.upper():
                        data["analyst_actions"]["monitor"] += 1
            except Exception as exc:
                logger.error(f"Error in soc_reports: {exc}")
                pass
        return data

    #  Narrative Generator 

    def _generate_narrative(self, report: SOCReport) -> str:
        """Generate a human-readable executive summary."""
        ss = report.system_status
        to = report.traffic_overview
        at = report.alerts_threats
        fa = report.file_analysis
        ai = report.ai_performance
        act = report.actions_taken

        lines = []
        lines.append(f"# SOC Status Report — {report.period_label}")
        lines.append(f"**Generated:** {report.generated_at_human}")
        lines.append("")

        # System status
        status_icon = "ACTIVE" if ss.get("monitoring_active") else "INACTIVE"
        lines.append(f"## System Status: {status_icon}")
        lines.append(f"- Monitoring mode: **{ss.get('monitoring_mode', 'N/A')}**")
        lines.append(f"- Devices discovered: **{ss.get('devices_connected', 0)}** ({ss.get('devices_online', 0)} online)")
        lines.append(f"- Network interface: {ss.get('network_interface', 'auto')}")
        lines.append(f"- Database: {ss.get('database_status', 'N/A')} ({ss.get('database_size_mb', 0)} MB)")
        lines.append("")

        # Traffic
        total_mb = round(to.get("total_bytes", 0) / 1_048_576, 2)
        lines.append(f"## Traffic Overview")
        lines.append(f"- Total packets: **{to.get('total_packets', 0):,}**")
        lines.append(f"- Bandwidth: **{to.get('bandwidth_mbps', 0)} Mbps** ({total_mb} MB total)")
        lines.append(f"- Active flows: {to.get('active_flows', 0)}")
        lines.append(f"- Packets/sec: {to.get('packets_per_second', 0)}")
        if to.get("top_senders"):
            top3 = to["top_senders"][:3]
            lines.append(f"- Top sender: {top3[0]['ip']} ({top3[0]['mb']} MB)")
        lines.append("")

        # Alerts
        lines.append(f"## Alerts & Threats")
        lines.append(f"- Total received: **{at.get('total_alerts_received', 0):,}**")
        lines.append(f"- Suppressed (noise): **{at.get('alerts_suppressed', 0):,}** ({at.get('suppression_rate', '0%')})")
        lines.append(f"- Actionable: {at.get('alerts_kept', 0):,}")
        by_sev = at.get("by_severity", {})
        sev_parts = [f"{s}: {c}" for s, c in by_sev.items() if c > 0]
        if sev_parts:
            lines.append(f"- By severity: {', '.join(sev_parts)}")
        threats = at.get("by_threat_type", {})
        if threats:
            t_parts = [f"{t}: {c}" for t, c in sorted(threats.items(), key=lambda x: -x[1])[:5]]
            lines.append(f"- Threat types: {', '.join(t_parts)}")
        lines.append("")

        # File analysis
        lines.append(f"## File Analysis")
        lines.append(f"- Files scanned: **{fa.get('files_scanned', 0)}**")
        lines.append(f"- Malicious detected: **{fa.get('malicious_detected', 0)}**")
        lines.append(f"- Suspicious: {fa.get('suspicious_detected', 0)}")
        lines.append(f"- Clean: {fa.get('clean_files', 0)}")
        lines.append("")

        # AI
        lines.append(f"## AI Performance")
        lines.append(f"- Trust score: **{ai.get('trust_score', 0)}/100** ({ai.get('trust_level', 'N/A')})")
        lines.append(f"- Agreement rate: {round(ai.get('agreement_rate', 0) * 100, 1)}%")
        lines.append(f"- Feedback signals: {ai.get('feedback_signals', 0)}")
        models = ai.get("models", {})
        active = [n for n, m in models.items() if m.get("trained")]
        lines.append(f"- Active models: {', '.join(active) if active else 'None'}")
        lines.append("")

        # Actions
        lines.append(f"## Actions Taken")
        lines.append(f"- IPs blocked: **{act.get('ips_blocked', 0)}**")
        lines.append(f"- Devices quarantined: **{act.get('devices_quarantined', 0)}**")
        lines.append(f"- Firewall rules applied: {act.get('firewall_rules_applied', 0)}")
        aa = act.get("analyst_actions", {})
        aa_parts = [f"{k}: {v}" for k, v in aa.items() if v > 0]
        if aa_parts:
            lines.append(f"- Analyst actions: {', '.join(aa_parts)}")
        lines.append("")

        return "\n".join(lines)

    def _generate_recommendations(self, report: SOCReport) -> list[str]:
        """Auto-generate actionable recommendations based on report data."""
        recs = []
        ss = report.system_status
        at = report.alerts_threats
        ai = report.ai_performance
        act = report.actions_taken
        fa = report.file_analysis

        if not ss.get("monitoring_active"):
            recs.append("Monitoring is INACTIVE — start the watchdog to resume packet capture and threat detection.")
        if ss.get("devices_threat", 0) > 3:
            recs.append(f"{ss['devices_threat']} devices flagged as threats — review and consider isolating compromised endpoints.")
        if at.get("alerts_suppressed", 0) > at.get("alerts_kept", 0) * 2:
            recs.append("High noise ratio detected — review suppression rules to ensure no true positives are being filtered.")
        if ai.get("trust_score", 0) < 50:
            recs.append(f"Trust score is {ai['trust_score']}/100 — provide more analyst feedback to improve AI accuracy.")
        if ai.get("feedback_signals", 0) < 20:
            recs.append("Fewer than 20 feedback signals — mark more alerts as TP/FP to train the feedback loop.")
        if fa.get("malicious_detected", 0) > 0:
            recs.append(f"{fa['malicious_detected']} malicious files detected — check sender IPs and isolate affected devices.")
        if act.get("ips_blocked", 0) == 0 and at.get("total_alerts_received", 0) > 10:
            recs.append("No IPs blocked despite alerts — consider enabling auto-response rules.")
        if not recs:
            recs.append("System operating within normal parameters. Continue monitoring.")
        return recs

    #  Report Builder 

    def generate_report(
        self,
        report_type: str = "on_demand",
        period_hours: int = 24,
    ) -> SOCReport:
        """Build a full SOC report from live data."""
        self._counter += 1
        now = time.time()
        period_start = now - (period_hours * 3600)
        report_id = f"SOC-RPT-{time.strftime('%Y%m%d')}-{self._counter:04d}"

        period_labels = {
            1: "Last Hour",
            6: "Last 6 Hours",
            24: "Last 24 Hours",
            168: "Last 7 Days (Weekly)",
            720: "Last 30 Days (Monthly)",
        }
        period_label = period_labels.get(period_hours, f"Last {period_hours} hours")

        report = SOCReport(
            report_id=report_id,
            report_type=report_type,
            generated_at=now,
            generated_at_human=time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(now)),
            period_start=period_start,
            period_end=now,
            period_label=period_label,
        )

        # Build all sections
        report.system_status = self._build_system_status()
        report.traffic_overview = self._build_traffic_overview()
        report.alerts_threats = self._build_alerts_threats()
        report.file_analysis = self._build_file_analysis()
        report.ai_performance = self._build_ai_performance()
        report.actions_taken = self._build_actions_taken()
        report.recommendations = self._generate_recommendations(report)
        report.executive_summary = self._generate_narrative(report)

        # Store in history
        self._history.add(report)

        # Persist to DB
        try:
            self._init_subsystems()
            if self._db:
                self._db.insert_audit_log({
                    "action": "REPORT_GENERATED",
                    "user_id": "system",
                    "username": "system",
                    "resource_type": "report",
                    "resource_id": report_id,
                    "detail": {"report_type": report_type, "period_hours": period_hours},
                })
        except Exception as exc:
            logger.warning(f"Failed to log report audit entry: {exc}")

        logger.info(f"Generated {report_type} report {report_id}")
        return report

    def generate_html_report(self, report: SOCReport) -> str:
        """Render a professional HTML report for PDF/browser viewing."""
        ss = report.system_status
        to = report.traffic_overview
        at = report.alerts_threats
        fa = report.file_analysis
        ai = report.ai_performance
        act = report.actions_taken

        def sev_color(sev):
            return {"critical": "#ef4444", "high": "#f97316", "medium": "#eab308", "low": "#22c55e"}.get(sev, "#888")

        def bar(pct, color="#6366f1"):
            w = min(pct, 100)
            return f'<div style="background:#1e1e2e;border-radius:4px;height:12px;width:100%"><div style="background:{color};height:12px;border-radius:4px;width:{w}%"></div></div>'

        # Build severity table rows
        sev_rows = ""
        for sev, count in at.get("by_severity", {}).items():
            total = max(at.get("total_alerts_received", 1), 1)
            pct = round(count / total * 100, 1)
            sev_rows += f'<tr><td style="color:{sev_color(sev)};font-weight:600">{sev.upper()}</td><td>{count}</td><td>{pct}%</td><td>{bar(pct, sev_color(sev))}</td></tr>'

        # Build threat type rows
        threat_rows = ""
        for ttype, count in sorted(at.get("by_threat_type", {}).items(), key=lambda x: -x[1]):
            threat_rows += f'<tr><td>{ttype}</td><td>{count}</td></tr>'

        # Build model rows
        model_rows = ""
        for name, info in ai.get("models", {}).items():
            status = "Trained" if info.get("trained") else "Not trained"
            color = "#22c55e" if info.get("trained") else "#ef4444"
            model_rows += f'<tr><td>{name}</td><td style="color:{color};font-weight:600">{status}</td><td>{info.get("samples", 0)}</td><td>{round(info.get("accuracy", 0) * 100, 1)}%</td></tr>'

        # Build recommendations
        recs_html = "".join(f'<li style="padding:4px 0">{r}</li>' for r in report.recommendations)

        # Top senders table
        sender_rows = ""
        for s in to.get("top_senders", [])[:5]:
            sender_rows += f'<tr><td>{s["ip"]}</td><td>{s["mb"]} MB</td></tr>'

        # Actions table
        action_rows = ""
        for action, count in act.get("analyst_actions", {}).items():
            if count > 0:
                action_rows += f'<tr><td>{action.title()}</td><td>{count}</td></tr>'
        for b in act.get("blocked_ips", [])[:10]:
            action_rows += f'<tr><td>Blocked IP</td><td>{b["ip"]} ({b["remaining"]}s remaining)</td></tr>'

        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>SOC Report — {report.report_id}</title>
<style>
  * {{ margin: 0; padding: 0; box-sizing: border-box; }}
  body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background: #0f0f1a; color: #e2e8f0; padding: 2rem; line-height: 1.6; }}
  .report {{ max-width: 900px; margin: 0 auto; }}
  .header {{ background: linear-gradient(135deg, #1a1a2e, #16213e); border-radius: 12px; padding: 2rem; margin-bottom: 2rem; border: 1px solid #333; }}
  .header h1 {{ font-size: 1.8rem; color: #818cf8; margin-bottom: 0.5rem; }}
  .header .meta {{ color: #94a3b8; font-size: 0.9rem; }}
  .section {{ background: #1a1a2e; border-radius: 10px; padding: 1.5rem; margin-bottom: 1.5rem; border: 1px solid #333; }}
  .section h2 {{ color: #818cf8; font-size: 1.2rem; margin-bottom: 1rem; padding-bottom: 0.5rem; border-bottom: 1px solid #333; }}
  .stat-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 1rem; }}
  .stat {{ background: #0f0f1a; border-radius: 8px; padding: 1rem; text-align: center; border: 1px solid #2a2a3e; }}
  .stat .value {{ font-size: 1.8rem; font-weight: 700; color: #818cf8; }}
  .stat .label {{ font-size: 0.75rem; color: #94a3b8; text-transform: uppercase; margin-top: 4px; }}
  table {{ width: 100%; border-collapse: collapse; margin-top: 0.5rem; }}
  th, td {{ padding: 8px 12px; text-align: left; border-bottom: 1px solid #2a2a3e; font-size: 0.85rem; }}
  th {{ color: #818cf8; font-weight: 600; text-transform: uppercase; font-size: 0.75rem; }}
  .recs {{ background: #1e293b; border-radius: 8px; padding: 1rem; }}
  .recs li {{ color: #fbbf24; margin-left: 1.2rem; margin-bottom: 4px; }}
  .footer {{ text-align: center; color: #64748b; font-size: 0.8rem; margin-top: 2rem; padding-top: 1rem; border-top: 1px solid #2a2a3e; }}
  @media print {{
    body {{ background: #fff; color: #1a1a1a; }}
    .section, .header {{ border-color: #ddd; background: #f9f9f9; }}
    .section h2 {{ color: #4f46e5; border-color: #ddd; }}
    .stat {{ background: #fff; border-color: #ddd; }}
    .stat .value {{ color: #4f46e5; }}
    th {{ color: #4f46e5; }}
  }}
</style>
</head>
<body>
<div class="report">

<div class="header">
  <h1>&#128737; SOC Status Report</h1>
  <div class="meta">
    Report ID: {report.report_id} &bull; Type: {report.report_type.upper()} &bull; Period: {report.period_label}<br>
    Generated: {report.generated_at_human}
  </div>
</div>

<!-- Section 1: System Status -->
<div class="section">
  <h2>&#9881; System Status</h2>
  <div class="stat-grid">
    <div class="stat">
      <div class="value" style="color:{'#22c55e' if ss.get('monitoring_active') else '#ef4444'}">{('ACTIVE' if ss.get('monitoring_active') else 'INACTIVE')}</div>
      <div class="label">Monitoring</div>
    </div>
    <div class="stat">
      <div class="value">{ss.get('devices_connected', 0)}</div>
      <div class="label">Devices Discovered</div>
    </div>
    <div class="stat">
      <div class="value">{ss.get('devices_online', 0)}</div>
      <div class="label">Devices Online</div>
    </div>
    <div class="stat">
      <div class="value">{ss.get('network_interface', 'auto')}</div>
      <div class="label">Interface</div>
    </div>
  </div>
</div>

<!-- Section 2: Traffic Overview -->
<div class="section">
  <h2>&#128200; Traffic Overview</h2>
  <div class="stat-grid">
    <div class="stat">
      <div class="value">{to.get('total_packets', 0):,}</div>
      <div class="label">Total Packets</div>
    </div>
    <div class="stat">
      <div class="value">{to.get('bandwidth_mbps', 0)}</div>
      <div class="label">Bandwidth (Mbps)</div>
    </div>
    <div class="stat">
      <div class="value">{to.get('packets_per_second', 0)}</div>
      <div class="label">Packets/sec</div>
    </div>
    <div class="stat">
      <div class="value">{to.get('active_flows', 0)}</div>
      <div class="label">Active Flows</div>
    </div>
  </div>
  <h3 style="margin-top:1rem;font-size:0.9rem;color:#818cf8">Top Senders</h3>
  <table>
    <tr><th>IP Address</th><th>Data Sent</th></tr>
    {sender_rows if sender_rows else '<tr><td colspan="2" style="color:#64748b">No data yet</td></tr>'}
  </table>
</div>

<!-- Section 3: Alerts & Threats -->
<div class="section">
  <h2>&#128680; Alerts & Threats</h2>
  <div class="stat-grid">
    <div class="stat">
      <div class="value">{at.get('total_alerts_received', 0):,}</div>
      <div class="label">Total Received</div>
    </div>
    <div class="stat">
      <div class="value" style="color:#22c55e">{at.get('alerts_suppressed', 0):,}</div>
      <div class="label">Suppressed (Noise)</div>
    </div>
    <div class="stat">
      <div class="value">{at.get('alerts_kept', 0):,}</div>
      <div class="label">Actionable Alerts</div>
    </div>
    <div class="stat">
      <div class="value">{at.get('suppression_rate', '0%')}</div>
      <div class="label">Suppression Rate</div>
    </div>
  </div>
  <h3 style="margin-top:1rem;font-size:0.9rem;color:#818cf8">By Severity</h3>
  <table>
    <tr><th>Severity</th><th>Count</th><th>%</th><th>Bar</th></tr>
    {sev_rows if sev_rows else '<tr><td colspan="4" style="color:#64748b">No alerts</td></tr>'}
  </table>
  <h3 style="margin-top:1rem;font-size:0.9rem;color:#818cf8">Threat Types</h3>
  <table>
    <tr><th>Type</th><th>Count</th></tr>
    {threat_rows if threat_rows else '<tr><td colspan="2" style="color:#64748b">No threats detected</td></tr>'}
  </table>
</div>

<!-- Section 4: File Analysis -->
<div class="section">
  <h2>&#128194; File Analysis</h2>
  <div class="stat-grid">
    <div class="stat">
      <div class="value">{fa.get('files_scanned', 0)}</div>
      <div class="label">Files Scanned</div>
    </div>
    <div class="stat">
      <div class="value" style="color:#ef4444">{fa.get('malicious_detected', 0)}</div>
      <div class="label">Malicious</div>
    </div>
    <div class="stat">
      <div class="value" style="color:#f97316">{fa.get('suspicious_detected', 0)}</div>
      <div class="label">Suspicious</div>
    </div>
    <div class="stat">
      <div class="value" style="color:#22c55e">{fa.get('clean_files', 0)}</div>
      <div class="label">Clean</div>
    </div>
  </div>
</div>

<!-- Section 5: AI Performance -->
<div class="section">
  <h2>&#129302; AI Performance</h2>
  <div class="stat-grid">
    <div class="stat">
      <div class="value">{ai.get('trust_score', 0)}/100</div>
      <div class="label">Trust Score ({ai.get('trust_level', 'N/A')})</div>
    </div>
    <div class="stat">
      <div class="value">{round(ai.get('agreement_rate', 0) * 100, 1)}%</div>
      <div class="label">Agreement Rate</div>
    </div>
    <div class="stat">
      <div class="value">{ai.get('feedback_signals', 0)}</div>
      <div class="label">Feedback Signals</div>
    </div>
    <div class="stat">
      <div class="value">{len([m for m in ai.get('models', {}).values() if m.get('trained')])}/{len(ai.get('models', {}))}</div>
      <div class="label">Models Trained</div>
    </div>
  </div>
  <h3 style="margin-top:1rem;font-size:0.9rem;color:#818cf8">Model Details</h3>
  <table>
    <tr><th>Model</th><th>Status</th><th>Samples</th><th>Accuracy</th></tr>
    {model_rows if model_rows else '<tr><td colspan="4" style="color:#64748b">No models loaded</td></tr>'}
  </table>
</div>

<!-- Section 6: Actions Taken -->
<div class="section">
  <h2>&#9889; Actions Taken</h2>
  <div class="stat-grid">
    <div class="stat">
      <div class="value" style="color:#ef4444">{act.get('ips_blocked', 0)}</div>
      <div class="label">IPs Blocked</div>
    </div>
    <div class="stat">
      <div class="value" style="color:#f97316">{act.get('devices_quarantined', 0)}</div>
      <div class="label">Devices Quarantined</div>
    </div>
    <div class="stat">
      <div class="value">{act.get('firewall_rules_applied', 0)}</div>
      <div class="label">Firewall Rules</div>
    </div>
  </div>
  <h3 style="margin-top:1rem;font-size:0.9rem;color:#818cf8">Analyst Actions</h3>
  <table>
    <tr><th>Action</th><th>Count</th></tr>
    {action_rows if action_rows else '<tr><td colspan="2" style="color:#64748b">No actions recorded</td></tr>'}
  </table>
</div>

<!-- Recommendations -->
<div class="section">
  <h2>&#128161; Recommendations</h2>
  <div class="recs">
    <ul>{recs_html}</ul>
  </div>
</div>

<div class="footer">
  SOC with AI &mdash; Automated Report &bull; {report.generated_at_human}<br>
  Powered by 6 AI models &bull; {report.report_id}
</div>

</div>
</body>
</html>"""
        return html

    #  Scheduled Reports 

    def generate_morning_report(self) -> SOCReport:
        """Quick overnight summary (last 24 hours)."""
        return self.generate_report(report_type="morning", period_hours=24)

    def generate_weekly_report(self) -> SOCReport:
        """Weekly trend analysis (last 7 days)."""
        return self.generate_report(report_type="weekly", period_hours=168)

    def generate_audit_report(self) -> SOCReport:
        """Full audit report with compliance evidence (last 30 days)."""
        return self.generate_report(report_type="audit", period_hours=720)

    def get_history(self, report_type: str = "", limit: int = 50) -> list[dict]:
        return self._history.list_reports(report_type, limit)

    def get_report_by_id(self, report_id: str) -> Optional[dict]:
        return self._history.get_report(report_id)


    #  PDF Generation 

    def generate_pdf_report(self, report: SOCReport) -> bytes:
        """Generate a professional PDF report using reportlab."""
        try:
            from reportlab.lib.pagesizes import A4
            from reportlab.lib.units import inch, mm
            from reportlab.lib.colors import HexColor, white, black
            from reportlab.platypus import (
                SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
                PageBreak, HRFlowable
            )
            from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
            from reportlab.lib.enums import TA_CENTER, TA_LEFT
        except ImportError as exc:
            logger.debug("Optional dependency not available: %s" % exc)
            raise ImportError("reportlab is required for PDF generation: pip install reportlab")

        import io
        buf = io.BytesIO()

        doc = SimpleDocTemplate(
            buf, pagesize=A4,
            leftMargin=20*mm, rightMargin=20*mm,
            topMargin=20*mm, bottomMargin=20*mm,
        )

        styles = getSampleStyleSheet()
        # Custom styles
        title_style = ParagraphStyle('ReportTitle', parent=styles['Title'],
            fontSize=22, textColor=HexColor('#4f46e5'), spaceAfter=6)
        subtitle_style = ParagraphStyle('Subtitle', parent=styles['Normal'],
            fontSize=10, textColor=HexColor('#64748b'), spaceAfter=16)
        section_style = ParagraphStyle('SectionHead', parent=styles['Heading2'],
            fontSize=13, textColor=HexColor('#4f46e5'), spaceBefore=14, spaceAfter=6)
        body_style = ParagraphStyle('Body', parent=styles['Normal'],
            fontSize=9, leading=13, spaceAfter=4)
        stat_style = ParagraphStyle('Stat', parent=styles['Normal'],
            fontSize=9, leading=12, spaceAfter=2)
        small_style = ParagraphStyle('Small', parent=styles['Normal'],
            fontSize=8, textColor=HexColor('#64748b'), spaceAfter=2)
        rec_style = ParagraphStyle('Rec', parent=styles['Normal'],
            fontSize=9, leading=12, textColor=HexColor('#b45309'), spaceAfter=3)

        elements = []
        ss = report.system_status
        to = report.traffic_overview
        at = report.alerts_threats
        fa = report.file_analysis
        ai = report.ai_performance
        act = report.actions_taken

        # Header
        elements.append(Paragraph("SOC Status Report", title_style))
        elements.append(Paragraph(
            f"Report ID: {report.report_id} | Type: {report.report_type.upper()} | "
            f"Period: {report.period_label} | Generated: {report.generated_at_human}",
            subtitle_style
        ))
        elements.append(HRFlowable(width="100%", thickness=1, color=HexColor('#334155')))
        elements.append(Spacer(1, 8))

        # Section 1: System Status
        elements.append(Paragraph("System Status", section_style))
        status_text = ("ACTIVE" if ss.get('monitoring_active') else "INACTIVE")
        elements.append(Paragraph(f"Monitoring: <b>{status_text}</b> | Mode: {ss.get('monitoring_mode', 'N/A')}", stat_style))
        elements.append(Paragraph(f"Devices: {ss.get('devices_connected', 0)} discovered, {ss.get('devices_online', 0)} online, {ss.get('devices_threat', 0)} threats", stat_style))
        elements.append(Paragraph(f"Interface: {ss.get('network_interface', 'auto')} | DB: {ss.get('database_status', 'N/A')} ({ss.get('database_size_mb', 0)} MB)", stat_style))
        elements.append(Spacer(1, 6))

        # Section 2: Traffic Overview
        elements.append(Paragraph("Traffic Overview", section_style))
        total_mb = round(to.get('total_bytes', 0) / 1_048_576, 2)
        elements.append(Paragraph(f"Total packets: <b>{to.get('total_packets', 0):,}</b> | Bandwidth: <b>{to.get('bandwidth_mbps', 0)} Mbps</b> ({total_mb} MB)", stat_style))
        elements.append(Paragraph(f"Packets/sec: {to.get('packets_per_second', 0)} | Active flows: {to.get('active_flows', 0)}", stat_style))
        top_senders = to.get('top_senders', [])
        if top_senders:
            sender_text = ', '.join([f"{s['ip']} ({s['mb']} MB)" for s in top_senders[:3]])
            elements.append(Paragraph(f"Top senders: {sender_text}", small_style))
        protocols = to.get('protocols', {})
        if protocols:
            proto_text = ', '.join([f"{p}: {c}" for p, c in sorted(protocols.items(), key=lambda x: -x[1])[:5]])
            elements.append(Paragraph(f"Protocols: {proto_text}", small_style))
        elements.append(Spacer(1, 6))

        # Section 3: Alerts & Threats
        elements.append(Paragraph("Alerts & Threats", section_style))
        elements.append(Paragraph(f"Total received: <b>{at.get('total_alerts_received', 0):,}</b> | Suppressed: <b>{at.get('alerts_suppressed', 0):,}</b> ({at.get('suppression_rate', '0%')})", stat_style))
        elements.append(Paragraph(f"Actionable: {at.get('alerts_kept', 0):,}", stat_style))
        by_sev = at.get('by_severity', {})
        if by_sev:
            sev_parts = [f"{s}: {c}" for s, c in by_sev.items() if c > 0]
            if sev_parts:
                elements.append(Paragraph(f"By severity: {', '.join(sev_parts)}", small_style))
        threats = at.get('by_threat_type', {})
        if threats:
            t_parts = [f"{t}: {c}" for t, c in sorted(threats.items(), key=lambda x: -x[1])[:5]]
            elements.append(Paragraph(f"Threat types: {', '.join(t_parts)}", small_style))
        elements.append(Spacer(1, 6))

        # Section 4: File Analysis
        elements.append(Paragraph("File Analysis", section_style))
        elements.append(Paragraph(f"Files scanned: <b>{fa.get('files_scanned', 0)}</b> | Malicious: <b>{fa.get('malicious_detected', 0)}</b> | Suspicious: {fa.get('suspicious_detected', 0)} | Clean: {fa.get('clean_files', 0)}", stat_style))
        elements.append(Spacer(1, 6))

        # Section 5: AI Performance
        elements.append(Paragraph("AI Performance", section_style))
        elements.append(Paragraph(f"Trust score: <b>{ai.get('trust_score', 0)}/100</b> ({ai.get('trust_level', 'N/A')}) | Agreement rate: {round(ai.get('agreement_rate', 0) * 100, 1)}%", stat_style))
        elements.append(Paragraph(f"Feedback signals: {ai.get('feedback_signals', 0)}", stat_style))
        models = ai.get('models', {})
        if models:
            model_rows = [["Model", "Status", "Samples", "Accuracy"]]
            for name, info in models.items():
                status = "Trained" if info.get('trained') else "Not trained"
                model_rows.append([name, status, str(info.get('samples', 0)), f"{round(info.get('accuracy', 0) * 100, 1)}%"])
            model_table = Table(model_rows, colWidths=[120, 70, 60, 70])
            model_table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), HexColor('#1e293b')),
                ('TEXTCOLOR', (0, 0), (-1, 0), HexColor('#818cf8')),
                ('FONTSIZE', (0, 0), (-1, -1), 8),
                ('GRID', (0, 0), (-1, -1), 0.5, HexColor('#334155')),
                ('ROWBACKGROUNDS', (0, 1), (-1, -1), [HexColor('#0f172a'), HexColor('#1e293b')]),
            ]))
            elements.append(model_table)
        elements.append(Spacer(1, 6))

        # Section 6: Actions Taken
        elements.append(Paragraph("Actions Taken", section_style))
        elements.append(Paragraph(f"IPs blocked: <b>{act.get('ips_blocked', 0)}</b> | Devices quarantined: <b>{act.get('devices_quarantined', 0)}</b> | Firewall rules: {act.get('firewall_rules_applied', 0)}", stat_style))
        aa = act.get('analyst_actions', {})
        aa_parts = [f"{k}: {v}" for k, v in aa.items() if v > 0]
        if aa_parts:
            elements.append(Paragraph(f"Analyst actions: {', '.join(aa_parts)}", small_style))
        elements.append(Spacer(1, 10))

        # Recommendations
        elements.append(HRFlowable(width="100%", thickness=0.5, color=HexColor('#334155')))
        elements.append(Paragraph("Recommendations", section_style))
        for rec in report.recommendations:
            elements.append(Paragraph(f"\u2022 {rec}", rec_style))

        elements.append(Spacer(1, 16))
        elements.append(HRFlowable(width="100%", thickness=0.5, color=HexColor('#334155')))
        elements.append(Paragraph(
            f"SOC with AI | Automated Report | {report.generated_at_human} | {report.report_id}",
            small_style
        ))

        doc.build(elements)
        return buf.getvalue()

    #  Report Comparison 

    def compare_reports(self, report_a: SOCReport, report_b: SOCReport) -> dict:
        """Compare two reports and calculate deltas for all key metrics.

        report_a is the OLDER report (baseline).
        report_b is the NEWER report (current).
        Returns a comparison dict with deltas, percentages, and trend indicators.
        """

        def delta(old, new):
            """Calculate absolute and percentage delta."""
            if old is None or new is None:
                return {"old": old, "new": new, "delta": 0, "pct": 0, "trend": "unchanged"}
            try:
                old = float(old)
                new = float(new)
            except (TypeError, ValueError) as exc:
                logger.warning("Validation/parse error: %s" % exc)
                return {"old": old, "new": new, "delta": 0, "pct": 0, "trend": "unchanged"}
            d = new - old
            pct = round((d / max(abs(old), 0.001)) * 100, 1)
            if abs(d) < 0.001:
                trend = "unchanged"
            elif d > 0:
                trend = "up"
            else:
                trend = "down"
            return {"old": round(old, 2), "new": round(new, 2), "delta": round(d, 2), "pct": pct, "trend": trend}

        sa = report_a.system_status
        sb = report_b.system_status
        ta = report_a.traffic_overview
        tb = report_b.traffic_overview
        aa = report_a.alerts_threats
        ab = report_b.alerts_threats
        fa = report_a.file_analysis
        fb = report_b.file_analysis
        aia = report_a.ai_performance
        aib = report_b.ai_performance
        acta = report_a.actions_taken
        actb = report_b.actions_taken

        comparison = {
            "report_a": {"id": report_a.report_id, "type": report_a.report_type, "generated": report_a.generated_at_human, "period": report_a.period_label},
            "report_b": {"id": report_b.report_id, "type": report_b.report_type, "generated": report_b.generated_at_human, "period": report_b.period_label},
            "sections": {
                "system_status": {
                    "devices": delta(sa.get("devices_connected", 0), sb.get("devices_connected", 0)),
                    "devices_online": delta(sa.get("devices_online", 0), sb.get("devices_online", 0)),
                    "devices_threat": delta(sa.get("devices_threat", 0), sb.get("devices_threat", 0)),
                    "devices_blocked": delta(sa.get("devices_blocked", 0), sb.get("devices_blocked", 0)),
                },
                "traffic_overview": {
                    "total_packets": delta(ta.get("total_packets", 0), tb.get("total_packets", 0)),
                    "bandwidth_mbps": delta(ta.get("bandwidth_mbps", 0), tb.get("bandwidth_mbps", 0)),
                    "packets_per_second": delta(ta.get("packets_per_second", 0), tb.get("packets_per_second", 0)),
                    "active_flows": delta(ta.get("active_flows", 0), tb.get("active_flows", 0)),
                },
                "alerts_threats": {
                    "total_received": delta(aa.get("total_alerts_received", 0), ab.get("total_alerts_received", 0)),
                    "suppressed": delta(aa.get("alerts_suppressed", 0), ab.get("alerts_suppressed", 0)),
                    "actionable": delta(aa.get("alerts_kept", 0), ab.get("alerts_kept", 0)),
                },
                "file_analysis": {
                    "files_scanned": delta(fa.get("files_scanned", 0), fb.get("files_scanned", 0)),
                    "malicious": delta(fa.get("malicious_detected", 0), fb.get("malicious_detected", 0)),
                    "suspicious": delta(fa.get("suspicious_detected", 0), fb.get("suspicious_detected", 0)),
                },
                "ai_performance": {
                    "trust_score": delta(aia.get("trust_score", 0), aib.get("trust_score", 0)),
                    "agreement_rate": delta(
                        round(aia.get("agreement_rate", 0) * 100, 1),
                        round(aib.get("agreement_rate", 0) * 100, 1),
                    ),
                    "feedback_signals": delta(aia.get("feedback_signals", 0), aib.get("feedback_signals", 0)),
                },
                "actions_taken": {
                    "ips_blocked": delta(acta.get("ips_blocked", 0), actb.get("ips_blocked", 0)),
                    "devices_quarantined": delta(acta.get("devices_quarantined", 0), actb.get("devices_quarantined", 0)),
                    "firewall_rules": delta(acta.get("firewall_rules_applied", 0), actb.get("firewall_rules_applied", 0)),
                },
            },
            "summary": self._generate_comparison_summary(sa, sb, ta, tb, aa, ab, fa, fb, aia, aib, acta, actb),
        }
        return comparison

    def _generate_comparison_summary(self, sa, sb, ta, tb, aa, ab, fa, fb, aia, aib, acta, actb) -> str:
        """Generate a human-readable comparison narrative."""
        lines = []
        lines.append("## Week-over-Week Comparison")
        lines.append("")

        # Traffic
        old_pkts = ta.get("total_packets", 0)
        new_pkts = tb.get("total_packets", 0)
        if old_pkts > 0:
            traffic_pct = round(((new_pkts - old_pkts) / max(old_pkts, 1)) * 100, 1)
            direction = "increased" if traffic_pct > 0 else "decreased"
            lines.append(f"- Traffic volume {direction} by {abs(traffic_pct)}% ({old_pkts:,} → {new_pkts:,} packets)")

        # Bandwidth
        old_bw = ta.get("bandwidth_mbps", 0)
        new_bw = tb.get("bandwidth_mbps", 0)
        if old_bw > 0:
            bw_pct = round(((new_bw - old_bw) / max(old_bw, 0.001)) * 100, 1)
            lines.append(f"- Bandwidth: {old_bw} → {new_bw} Mbps ({'+' if bw_pct > 0 else ''}{bw_pct}%)")

        # Alerts
        old_alerts = aa.get("total_alerts_received", 0)
        new_alerts = ab.get("total_alerts_received", 0)
        if old_alerts > 0:
            alert_pct = round(((new_alerts - old_alerts) / max(old_alerts, 1)) * 100, 1)
            lines.append(f"- Alerts: {old_alerts:,} → {new_alerts:,} ({'+' if alert_pct > 0 else ''}{alert_pct}%)")

        # Suppression
        old_supp = aa.get("alerts_suppressed", 0)
        new_supp = ab.get("alerts_suppressed", 0)
        if old_supp != new_supp:
            lines.append(f"- Noise suppressed: {old_supp:,} → {new_supp:,}")

        # Trust score
        old_trust = aia.get("trust_score", 0)
        new_trust = aib.get("trust_score", 0)
        if old_trust != new_trust:
            direction = "improved" if new_trust > old_trust else "declined"
            lines.append(f"- Trust score {direction}: {old_trust} → {new_trust}")

        # Agreement rate
        old_agree = round(aia.get("agreement_rate", 0) * 100, 1)
        new_agree = round(aib.get("agreement_rate", 0) * 100, 1)
        if old_agree != new_agree:
            lines.append(f"- Analyst agreement: {old_agree}% → {new_agree}%")

        # File scans
        old_scans = fa.get("files_scanned", 0)
        new_scans = fb.get("files_scanned", 0)
        if old_scans > 0 or new_scans > 0:
            lines.append(f"- Files scanned: {old_scans} → {new_scans}")

        # Malicious
        old_mal = fa.get("malicious_detected", 0)
        new_mal = fb.get("malicious_detected", 0)
        if old_mal != new_mal:
            lines.append(f"- Malicious files: {old_mal} → {new_mal}")

        # Actions
        old_blocked = acta.get("ips_blocked", 0)
        new_blocked = actb.get("ips_blocked", 0)
        if old_blocked != new_blocked:
            lines.append(f"- IPs blocked: {old_blocked} → {new_blocked}")

        old_quar = acta.get("devices_quarantined", 0)
        new_quar = actb.get("devices_quarantined", 0)
        if old_quar != new_quar:
            lines.append(f"- Devices quarantined: {old_quar} → {new_quar}")

        if len(lines) == 1:
            lines.append("- No significant changes detected between reports.")

        return "\n".join(lines)

    def get_latest_pair(self) -> tuple[Optional[SOCReport], Optional[SOCReport]]:
        """Get the two most recent reports for comparison."""
        history = self._history.list_reports(limit=2)
        if len(history) < 2:
            return None, None

        def dict_to_report(data: dict) -> SOCReport:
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

        return dict_to_report(history[1]), dict_to_report(history[0])


# Module-level singleton
soc_report_engine = SOCReportEngine()
