"""
SOC with AI — Persistent Database Layer

Provides SQLite by default with an upgrade path to PostgreSQL.
Handles alert storage, traffic logs, file scans, and incidents.

Usage:
    from src.db import db
    await db.init()
    await db.insert_alert({...})
    alerts = await db.get_alerts(limit=50, offset=0)
"""

from .database import Database, get_db

__all__ = ["Database", "get_db", "db"]
