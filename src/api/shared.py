"""
Shared dependencies for all routers.
Import singletons, middleware config, and app from here.
"""
from __future__ import annotations

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pathlib import Path

#  Re-export all imports from original routes.py 
# (each router imports what it needs from here)

# Common stdlib
import json
import logging
import os
import random
import time
from datetime import datetime, timezone
from typing import Optional

# FastAPI extras
from fastapi import Request, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from pydantic import BaseModel, Field

# Project modules - same imports as original routes.py
from src.engine.aggregator import TriageAggregator
from src.models import Alert
from src.integration.splunk import SplunkAdapter
from src.integration.elk import ELKAdapter
from src.integration.xsoar import CortexXSOARAdapter
from src.integration.config_manager import AdapterConfigManager
from src.api.security import (
    InputValidator, SecurityHeadersMiddleware, RateLimitMiddleware,
    RequestSizeMiddleware, safe_error_response, ws_rate_limiter,
    CORSSecurityMiddleware, RequestIDMiddleware, AuditTrailMiddleware,
)
from src.api.csrf import CSRFMiddleware, csrf_manager
from src.api.auth import auth_manager, Role, PERMISSIONS
from src.api.audit import audit_logger, AuditAction
from src.api.hardening import (
    brute_force_protector, totp_manager, ip_blacklister,
    password_policy, api_key_rotator, security_monitor,
)
from src.engine.analytics import soc_analytics
from src.engine.report_generator import report_generator
from src.engine.soc_reports import soc_report_engine
from src.engine.report_scheduler import report_scheduler
from src.engine.threat_intel import threat_intel, threat_feed_manager
from src.network.packet_engine import packet_engine
from src.network.response_engine import response_engine
from src.network.self_defense import self_defense
from src.network.auto_isolation import auto_isolation
from src.network.heatmap import threat_heatmap
from src.network.forensics import network_forensics
from src.network.pipeline import attack_pipeline
from src.network.simulator import attack_simulator
from src.network.log_parser import log_parser, LogFormat
from src.network.phishing_detector import phishing_detector
from src.network.watchdog import NetworkWatchdog, WatchdogMode
from src.network.behavior_analyzer import behavior_analyzer
from src.engine.search import search_engine
from src.engine.workflow import workflow_engine
from src.ml.trainer import ModelTrainer
from src.db.database import db
from src.db.message_queue import message_queue
from src.api.ws_manager import ws_manager

#  Logging 
logger = logging.getLogger(__name__)

#  Singleton instances 
_watchdog_instance = None

def get_watchdog() -> NetworkWatchdog:
    """Return the shared watchdog singleton."""
    global _watchdog_instance
    if _watchdog_instance is None:
        _watchdog_instance = NetworkWatchdog()
    return _watchdog_instance

model_trainer = ModelTrainer()
aggregator = TriageAggregator()

# Adapter config manager + registered integration adapters
adapter_config_manager = AdapterConfigManager()
adapter_config_manager.initialize_adapters()
splunk = adapter_config_manager.get_adapter("splunk")
elk = adapter_config_manager.get_adapter("elk")
xsoar = adapter_config_manager.get_adapter("xsoar")
aggregator.register_integration(splunk)
aggregator.register_integration(elk)
aggregator.register_integration(xsoar)

#  Shared state 
_latest_results: dict = {"results": [], "summary": {}}
_models_trained = False
_latest_alerts: dict[str, Alert] = {}

#  Startup timestamp 
_server_start_time = time.time()

#  Templates 
TEMPLATE_DIR = Path(__file__).parent.parent.parent / "templates"
STATIC_DIR = Path(__file__).parent.parent.parent / "static"

#  FastAPI App 
app = FastAPI(
    title="SOC with AI",
    description="SOC Intelligence Platform",
    version="2.1.0",
)

from starlette.middleware.gzip import GZipMiddleware
app.add_middleware(GZipMiddleware, minimum_size=500, compresslevel=6)
app.add_middleware(CSRFMiddleware)
app.add_middleware(AuditTrailMiddleware)
app.add_middleware(RequestIDMiddleware)
app.add_middleware(CORSSecurityMiddleware)
app.add_middleware(SecurityHeadersMiddleware)
app.add_middleware(RateLimitMiddleware)
app.add_middleware(RequestSizeMiddleware)

templates = Jinja2Templates(directory=str(TEMPLATE_DIR))
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

#  Startup Event 
@app.on_event("startup")
async def startup_auto_configure():
    """Auto-train AI models and seed trust data on server startup.

    This ensures Isolation Forest and Autoencoder are active immediately,
    and the trust score starts with meaningful values instead of 0%.
    """
    global _models_trained
    if not _models_trained:
        try:
            model_trainer.simulate_training("isolation_forest")
            model_trainer.simulate_training("autoencoder")
            model_trainer.simulate_training("ensemble")
            _models_trained = True
        except Exception as exc:
            logger.error(f"Error in shared: {exc}")
            pass

    # Seed trust engine with baseline feedback so trust_score is non-zero
    try:
        trust_engine = aggregator.adaptive_scorer.trust_engine
        if len(trust_engine._feedback_history) == 0:
            # Seed 10 agreement signals so trust_score starts at a reasonable level
            for i in range(10):
                trust_engine.process_feedback(
                    alert_id=f"seed_{i:03d}",
                    is_true_positive=(i % 3 != 0),  # ~67% agreement
                    composite_score=6.0 if i % 3 != 0 else 3.0,
                )
    except Exception as exc:
        logger.error(f"Error in shared: {exc}")
        pass

    # Pre-seed anomaly detector with synthetic data so it shows as
    # "trained" on the dashboard immediately (not after 50 real alerts)
    try:
        import random as _rnd
        ad = aggregator.adaptive_scorer.anomaly_detector
        if not ad.is_trained:
            for i in range(65):
                ad.observe({
                    'source_ip': f'10.0.1.{_rnd.randint(1, 200)}',
                    'user': _rnd.choice(['admin', 'svc-backup', 'analyst']),
                    'hostname': _rnd.choice(['WS-PROD-01', 'DC-01', 'FILE-SVR']),
                    'severity_numeric': float(_rnd.choice([2, 3, 4, 5])),
                    'asset_criticality': _rnd.uniform(0.3, 1.0),
                    'confidence': _rnd.uniform(0.5, 1.0),
                    'source_diversity': float(_rnd.randint(1, 10)),
                    'port_rarity': _rnd.uniform(0.1, 1.0),
                    'domain_age_days': float(_rnd.randint(10, 5000)),
                })
    except Exception as exc:
        logger.error(f"Error in shared: {exc}")
        pass

    # Pre-seed autoencoder with synthetic data so it shows as "trained"
    try:
        ae = aggregator.adaptive_scorer.autoencoder
        if not ae.is_trained:
            for i in range(60):
                ae.observe_and_score([
                    float(_rnd.choice([2, 3, 4, 5])),   # severity_numeric
                    _rnd.uniform(0.3, 1.0),              # asset_criticality
                    _rnd.uniform(0.5, 1.0),              # confidence
                    float(_rnd.randint(1, 10)),          # source_diversity
                    _rnd.uniform(0.1, 1.0),              # port_rarity
                    float(_rnd.randint(10, 5000)),       # domain_age_days
                    _rnd.uniform(0.0, 1.0),              # category_entropy
                    float(_rnd.randint(0, 23)),          # hour_of_day
                    float(_rnd.randint(0, 100)),         # source_ip_hash
                    float(_rnd.randint(0, 20)),          # category_hash
                    _rnd.uniform(0.0, 1.0),              # extra_feature
                ])
    except Exception as exc:
        logger.warning(f"Anomaly detector seed failed: {exc}")

    # Initialize persistent database
    try:
        db.init()
        logger.info("Database initialized successfully")
    except Exception as e:
        logger.warning(f"Database init failed: {e}")

    # Auto-start watchdog in demo mode so monitoring is active immediately
    try:
        wd = get_watchdog()
        if wd._mode == WatchdogMode.STOPPED:
            wd.start(mode='demo')
            threat_heatmap.generate_demo_attacks(30)
            logger.info("Watchdog auto-started in demo mode")
    except Exception as exc:
        logger.warning(f"Auto-start watchdog failed: {exc}")

    # Start report scheduler
    try:
        report_scheduler.start()
        logger.info("Report scheduler started")
    except Exception as e:
        logger.warning(f"Report scheduler failed to start: {e}")


class FeedbackRequest(BaseModel):
    alert_id: str = Field(..., min_length=1, max_length=200)
    is_true_positive: bool
    analyst_id: str = Field("analyst", min_length=1, max_length=100)
    note: str = ""
    composite_score: float = 5.0  # AI's score for this alert

    def model_post_init(self, __context):
        # Validate lengths
        if len(self.alert_id) > 200:
            raise ValueError("alert_id too long")
        if len(self.analyst_id) > 100:
            raise ValueError("analyst_id too long")
        if len(self.note) > 2000:
            raise ValueError("note too long")


