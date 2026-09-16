"""
SOC with AI — Automated Report Scheduler

Uses APScheduler to generate and deliver SOC reports on a schedule.

Features:
  - Daily morning report at a configurable time (default 08:00)
  - Weekly report every Monday at a configurable time (default 09:00)
  - Audit report on the 1st of each month at midnight
  - Email delivery via SMTP (Gmail, Outlook, custom SMTP)
  - In-memory delivery fallback (stores in report history)
  - Configurable recipients per report type
  - Full API for start/stop/configure/status

Usage:
    from src.engine.report_scheduler import report_scheduler
    report_scheduler.start()
    report_scheduler.add_recipient("morning", "soc-manager@company.com")
"""

from __future__ import annotations

import time
import logging
import threading
import smtplib
import ssl
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from email.mime.base import MIMEBase
from email import encoders
from typing import Optional
from dataclasses import dataclass, field

logger = logging.getLogger("soc.scheduler")


@dataclass
class EmailConfig:
    """SMTP email configuration."""
    smtp_host: str = "smtp.gmail.com"
    smtp_port: int = 587
    smtp_user: str = ""
    smtp_password: str = ""
    use_tls: bool = True
    from_name: str = "SOC with AI"
    from_email: str = ""
    enabled: bool = False

    def to_dict(self) -> dict:
        return {
            "smtp_host": self.smtp_host,
            "smtp_port": self.smtp_port,
            "smtp_user": self.smtp_user,
            "smtp_password": "***" if self.smtp_password else "",
            "use_tls": self.use_tls,
            "from_name": self.from_name,
            "from_email": self.from_email,
            "enabled": self.enabled,
        }


@dataclass
class ScheduleConfig:
    """Schedule configuration for a report type."""
    report_type: str
    enabled: bool = True
    cron_hour: int = 8
    cron_minute: int = 0
    cron_day_of_week: str = ""       # e.g. "mon" for weekly
    cron_day: int = 0                # e.g. 1 for monthly
    recipients: list[str] = field(default_factory=list)
    subject_prefix: str = "SOC Report"
    last_run: float = 0.0
    last_status: str = "pending"
    total_runs: int = 0
    errors: int = 0

    def to_dict(self) -> dict:
        return {
            "report_type": self.report_type,
            "enabled": self.enabled,
            "cron_hour": self.cron_hour,
            "cron_minute": self.cron_minute,
            "cron_day_of_week": self.cron_day_of_week,
            "cron_day": self.cron_day,
            "recipients": self.recipients,
            "subject_prefix": self.subject_prefix,
            "last_run": self.last_run,
            "last_run_human": time.strftime(
                "%Y-%m-%d %H:%M:%S UTC", time.gmtime(self.last_run)
            ) if self.last_run else "Never",
            "last_status": self.last_status,
            "total_runs": self.total_runs,
            "errors": self.errors,
        }


class ReportScheduler:
    """Manages scheduled report generation and email delivery."""

    def __init__(self):
        self._scheduler = None
        self._email_config = EmailConfig()
        self._schedules: dict[str, ScheduleConfig] = {}
        self._running = False
        self._lock = threading.Lock()
        self._report_engine = None
        self._init_defaults()

    def _init_defaults(self):
        """Initialize default schedules for morning, weekly, and audit reports."""
        self._schedules["morning"] = ScheduleConfig(
            report_type="morning",
            enabled=True,
            cron_hour=8,
            cron_minute=0,
            subject_prefix="Daily SOC Morning Report",
        )
        self._schedules["weekly"] = ScheduleConfig(
            report_type="weekly",
            enabled=True,
            cron_hour=9,
            cron_minute=0,
            cron_day_of_week="mon",
            subject_prefix="Weekly SOC Report",
        )
        self._schedules["audit"] = ScheduleConfig(
            report_type="audit",
            enabled=True,
            cron_hour=0,
            cron_minute=0,
            cron_day=1,
            subject_prefix="Monthly SOC Audit Report",
        )

    def _get_report_engine(self):
        if self._report_engine is None:
            from src.engine.soc_reports import soc_report_engine
            self._report_engine = soc_report_engine
        return self._report_engine

    #  Scheduler Lifecycle 

    def start(self):
        """Start the APScheduler with all configured schedules."""
        if self._running:
            return

        try:
            from apscheduler.schedulers.background import BackgroundScheduler
            from apscheduler.triggers.cron import CronTrigger
        except ImportError as exc:
            logger.warning("APScheduler not installed. Report scheduling disabled.")
            return

        self._scheduler = BackgroundScheduler(
            job_defaults={
                "coalesce": True,
                "max_instances": 1,
                "misfire_grace_time": 3600,
            }
        )

        # Register schedules
        for name, cfg in self._schedules.items():
            if not cfg.enabled:
                continue

            trigger_kwargs = {
                "hour": cfg.cron_hour,
                "minute": cfg.cron_minute,
            }
            if cfg.cron_day_of_week:
                trigger_kwargs["day_of_week"] = cfg.cron_day_of_week
            if cfg.cron_day:
                trigger_kwargs["day"] = cfg.cron_day

            trigger = CronTrigger(**trigger_kwargs)
            self._scheduler.add_job(
                func=self._run_scheduled_report,
                trigger=trigger,
                args=[name],
                id=f"soc_report_{name}",
                name=f"SOC Report: {name}",
                replace_existing=True,
            )
            logger.info(f"Scheduled {name} report at {cfg.cron_hour:02d}:{cfg.cron_minute:02d}")

        self._scheduler.start()
        self._running = True
        logger.info("Report scheduler started")

    def stop(self):
        """Stop the scheduler."""
        if self._scheduler and self._running:
            self._scheduler.shutdown(wait=False)
            self._running = False
            logger.info("Report scheduler stopped")

    #  Report Execution 

    def _run_scheduled_report(self, report_type: str):
        """Generate and deliver a scheduled report."""
        cfg = self._schedules.get(report_type)
        if not cfg:
            return

        with self._lock:
            cfg.total_runs += 1
            cfg.last_run = time.time()
            cfg.last_status = "running"

        try:
            engine = self._get_report_engine()

            # Map report type to period hours
            period_map = {"morning": 24, "weekly": 168, "audit": 720}
            period_hours = period_map.get(report_type, 24)

            report = engine.generate_report(
                report_type=report_type,
                period_hours=period_hours,
            )
            html = engine.generate_html_report(report)

            # Deliver via email if configured
            if self._email_config.enabled and cfg.recipients:
                self._send_email(cfg, report, html)

            with self._lock:
                cfg.last_status = "delivered"
                logger.info(f"Scheduled {report_type} report generated: {report.report_id}")

        except Exception as e:
            with self._lock:
                cfg.last_status = f"error: {str(e)[:100]}"
                cfg.errors += 1
            logger.error(f"Scheduled {report_type} report failed: {e}")

    #  Email Delivery 

    def _send_email(self, cfg: ScheduleConfig, report, html: str):
        """Send report via SMTP email."""
        if not self._email_config.smtp_user or not cfg.recipients:
            return

        subject = f"{cfg.subject_prefix} — {report.generated_at_human}"
        body_text = report.executive_summary

        msg = MIMEMultipart("alternative")
        msg["Subject"] = subject
        msg["From"] = f"{self._email_config.from_name} <{self._email_config.from_email or self._email_config.smtp_user}>"
        msg["To"] = ", ".join(cfg.recipients)

        # Plain text fallback
        msg.attach(MIMEText(body_text, "plain", "utf-8"))

        # HTML report
        msg.attach(MIMEText(html, "html", "utf-8"))

        try:
            context = ssl.create_default_context()
            with smtplib.SMTP(self._email_config.smtp_host, self._email_config.smtp_port) as server:
                if self._email_config.use_tls:
                    server.starttls(context=context)
                server.login(self._email_config.smtp_user, self._email_config.smtp_password)
                server.sendmail(
                    self._email_config.from_email or self._email_config.smtp_user,
                    cfg.recipients,
                    msg.as_string(),
                )
            logger.info(f"Email sent to {cfg.recipients} for {cfg.report_type} report")
        except Exception as e:
            logger.error(f"Email send failed: {e}")
            raise

    #  Configuration API 

    def configure_email(self, config: dict) -> dict:
        """Update email SMTP configuration."""
        for key, val in config.items():
            if hasattr(self._email_config, key):
                setattr(self._email_config, key, val)
        return self._email_config.to_dict()

    def configure_schedule(self, report_type: str, config: dict) -> dict:
        """Update a report schedule configuration."""
        if report_type not in self._schedules:
            return {"error": f"Unknown report type: {report_type}"}

        cfg = self._schedules[report_type]
        for key, val in config.items():
            if hasattr(cfg, key) and key != "total_runs" and key != "errors":
                setattr(cfg, key, val)

        # Reschedule if running
        if self._running and self._scheduler:
            self._reschedule_job(report_type)

        return cfg.to_dict()

    def _reschedule_job(self, report_type: str):
        """Reschedule a job after configuration change (runs in background thread)."""
        def _do_reschedule():
            try:
                from apscheduler.triggers.cron import CronTrigger
                job_id = f"soc_report_{report_type}"
                try:
                    self._scheduler.remove_job(job_id)
                except Exception as exc:
                    logger.error(f"Error in report_scheduler: {exc}")
                    pass
                cfg = self._schedules[report_type]
                if not cfg.enabled:
                    return
                trigger_kwargs = {"hour": cfg.cron_hour, "minute": cfg.cron_minute}
                if cfg.cron_day_of_week:
                    trigger_kwargs["day_of_week"] = cfg.cron_day_of_week
                if cfg.cron_day:
                    trigger_kwargs["day"] = cfg.cron_day
                self._scheduler.add_job(
                    func=self._run_scheduled_report,
                    trigger=CronTrigger(**trigger_kwargs),
                    args=[report_type],
                    id=job_id,
                    name=f"SOC Report: {report_type}",
                    replace_existing=True,
                )
            except Exception as e:
                logger.error(f"Reschedule failed for {report_type}: {e}")
        t = threading.Thread(target=_do_reschedule, daemon=True)
        t.start()

    def add_recipient(self, report_type: str, email: str) -> dict:
        """Add an email recipient to a report schedule."""
        if report_type not in self._schedules:
            return {"error": f"Unknown report type: {report_type}"}
        cfg = self._schedules[report_type]
        if email not in cfg.recipients:
            cfg.recipients.append(email)
        return cfg.to_dict()

    def remove_recipient(self, report_type: str, email: str) -> dict:
        """Remove an email recipient from a report schedule."""
        if report_type not in self._schedules:
            return {"error": f"Unknown report type: {report_type}"}
        cfg = self._schedules[report_type]
        if email in cfg.recipients:
            cfg.recipients.remove(email)
        return cfg.to_dict()

    def run_now(self, report_type: str) -> dict:
        """Manually trigger a report generation right now."""
        if report_type not in self._schedules:
            return {"error": f"Unknown report type: {report_type}"}

        try:
            self._run_scheduled_report(report_type)
            return {"status": "triggered", "report_type": report_type}
        except Exception as e:
            logger.error("Unexpected error: %s" % e)
            return {"status": "error", "error": str(e)}

    #  Status API 

    def get_status(self) -> dict:
        """Get full scheduler status."""
        next_runs = {}
        if self._scheduler:
            for job in self._scheduler.get_jobs():
                report_type = job.id.replace("soc_report_", "")
                next_runs[report_type] = {
                    "next_run": str(job.next_run_time) if job.next_run_time else "N/A",
                }

        return {
            "running": self._running,
            "email_config": self._email_config.to_dict(),
            "schedules": {
                name: {
                    **cfg.to_dict(),
                    "next_run": next_runs.get(name, {}).get("next_run", "N/A"),
                }
                for name, cfg in self._schedules.items()
            },
            "total_schedules": len(self._schedules),
            "enabled_count": sum(1 for c in self._schedules.values() if c.enabled),
        }

    def get_schedule(self, report_type: str) -> Optional[dict]:
        """Get a specific schedule configuration."""
        cfg = self._schedules.get(report_type)
        return cfg.to_dict() if cfg else None

    def list_schedules(self) -> list[dict]:
        """List all schedules."""
        return [cfg.to_dict() for cfg in self._schedules.values()]


# Module-level singleton
report_scheduler = ReportScheduler()
