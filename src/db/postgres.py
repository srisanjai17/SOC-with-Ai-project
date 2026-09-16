"""
SOC with AI — PostgreSQL Database Adapter

Drop-in replacement for SQLite that uses PostgreSQL for production.
Supports connection pooling via psycopg2.

Environment Variables:
  SOC_DB_URL: postgresql://user:password@host:5432/soc_db

Usage:
  Set SOC_DB_URL in .env to switch from SQLite to PostgreSQL.
  No code changes needed — the Database class auto-detects the backend.
"""

from __future__ import annotations

import os
import json
import time
import logging
from contextlib import contextmanager
from typing import Optional, Any

logger = logging.getLogger("soc.db.postgres")

# PostgreSQL connection string
DB_URL = os.environ.get("SOC_DB_URL", "")


class PostgresDatabase:
    """PostgreSQL backend using psycopg2 with connection pooling."""

    def __init__(self, db_url: str = ""):
        self.db_url = db_url or DB_URL
        self._initialized = False
        self._pool = None

    def _get_pool(self):
        """Lazy-init connection pool."""
        if self._pool is None:
            try:
                import psycopg2
                from psycopg2 import pool
                self._pool = pool.ThreadedConnectionPool(
                    minconn=2,
                    maxconn=20,
                    dsn=self.db_url,
                )
                logger.info(f"PostgreSQL pool created: {self.db_url.split('@')[-1]}")
            except ImportError as exc:
                raise RuntimeError("psycopg2 not installed. Run: pip install psycopg2-binary")
            except Exception as exc:
                logger.error(f"PostgreSQL connection failed: {exc}")
                raise
        return self._pool

    @contextmanager
    def cursor(self):
        """Context manager for PostgreSQL cursor with auto-commit."""
        pool = self._get_pool()
        conn = pool.getconn()
        cur = conn.cursor()
        try:
            yield cur
            conn.commit()
        except Exception as exc:
            conn.rollback()
            logger.error(f"PostgreSQL error: {exc}")
            raise
        finally:
            cur.close()
            pool.putconn(conn)

    def init(self):
        """Initialize PostgreSQL schema."""
        if self._initialized:
            return

        with self.cursor() as cur:
            cur.execute(SCHEMA_POSTGRES)
        self._initialized = True
        logger.info("PostgreSQL schema initialized")

    def is_available(self) -> bool:
        """Check if PostgreSQL is reachable."""
        try:
            with self.cursor() as cur:
                cur.execute("SELECT 1")
            return True
        except Exception as exc:
            logger.debug(f"PostgreSQL health check failed: {exc}")
            return False

    def health_check(self) -> dict:
        """Return database health info."""
        try:
            with self.cursor() as cur:
                cur.execute("SELECT version()")
                version = cur.fetchone()[0]
                cur.execute("SELECT count(*) FROM alerts")
                alert_count = cur.fetchone()[0]
            return {
                "backend": "postgresql",
                "status": "healthy",
                "version": version,
                "alert_count": alert_count,
            }
        except Exception as exc:
            logger.error("Unexpected error: %s" % exc)
            return {"backend": "postgresql", "status": "unhealthy", "error": str(exc)}


SCHEMA_POSTGRES = """
-- Alerts table
CREATE TABLE IF NOT EXISTS alerts (
    id SERIAL PRIMARY KEY,
    title TEXT NOT NULL,
    description TEXT DEFAULT '',
    source TEXT DEFAULT 'siem',
    severity TEXT DEFAULT 'medium',
    category TEXT DEFAULT 'unknown',
    source_ip TEXT DEFAULT '',
    dest_ip TEXT DEFAULT '',
    source_port INTEGER DEFAULT 0,
    dest_port INTEGER DEFAULT 0,
    protocol TEXT DEFAULT '',
    score REAL DEFAULT 0.0,
    metadata TEXT DEFAULT '{}',
    status TEXT DEFAULT 'open',
    analyst_id TEXT DEFAULT '',
    feedback TEXT DEFAULT '',
    created_at TIMESTAMP DEFAULT NOW(),
    updated_at TIMESTAMP DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);
CREATE INDEX IF NOT EXISTS idx_alerts_category ON alerts(category);
CREATE INDEX IF NOT EXISTS idx_alerts_score ON alerts(score DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_created ON alerts(created_at DESC);

-- Triage results
CREATE TABLE IF NOT EXISTS triage_results (
    id SERIAL PRIMARY KEY,
    alert_id INTEGER REFERENCES alerts(id),
    action TEXT DEFAULT 'investigate',
    composite_score REAL DEFAULT 0.0,
    explanation TEXT DEFAULT '{}',
    mitre_mapping TEXT DEFAULT '',
    timestamp REAL DEFAULT 0,
    created_at TIMESTAMP DEFAULT NOW()
);

-- Feedback history
CREATE TABLE IF NOT EXISTS feedback (
    id SERIAL PRIMARY KEY,
    alert_id INTEGER REFERENCES alerts(id),
    user_id TEXT DEFAULT '',
    agreed BOOLEAN DEFAULT TRUE,
    confidence REAL DEFAULT 0.5,
    timestamp REAL DEFAULT 0,
    created_at TIMESTAMP DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_feedback_user ON feedback(user_id);

-- Audit log
CREATE TABLE IF NOT EXISTS audit_log (
    id SERIAL PRIMARY KEY,
    entry_id TEXT UNIQUE,
    action TEXT NOT NULL,
    severity TEXT DEFAULT 'info',
    user_id TEXT DEFAULT '',
    username TEXT DEFAULT '',
    ip_address TEXT DEFAULT '',
    resource_type TEXT DEFAULT '',
    resource_id TEXT DEFAULT '',
    detail TEXT DEFAULT '{}',
    timestamp REAL DEFAULT 0,
    created_at TIMESTAMP DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_log(action);
CREATE INDEX IF NOT EXISTS idx_audit_user ON audit_log(user_id);
CREATE INDEX IF NOT EXISTS idx_audit_time ON audit_log(timestamp DESC);

-- Reports
CREATE TABLE IF NOT EXISTS reports (
    id SERIAL PRIMARY KEY,
    report_id TEXT UNIQUE,
    report_type TEXT DEFAULT 'on_demand',
    title TEXT DEFAULT '',
    data TEXT DEFAULT '{}',
    created_at TIMESTAMP DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_reports_type ON reports(report_type);

-- Users
CREATE TABLE IF NOT EXISTS users (
    user_id TEXT PRIMARY KEY,
    username TEXT UNIQUE NOT NULL,
    display_name TEXT DEFAULT '',
    password_hash TEXT NOT NULL,
    role TEXT DEFAULT 'analyst',
    enabled BOOLEAN DEFAULT TRUE,
    last_login REAL DEFAULT 0,
    created_at TIMESTAMP DEFAULT NOW()
);
"""


def get_database():
    """Factory: return PostgreSQL if SOC_DB_URL is set, else SQLite."""
    if DB_URL:
        try:
            db = PostgresDatabase()
            if db.is_available():
                logger.info("Using PostgreSQL backend")
                return db
            else:
                logger.warning("PostgreSQL unavailable, falling back to SQLite")
        except Exception as exc:
            logger.warning(f"PostgreSQL init failed ({exc}), falling back to SQLite")

    # Fall back to SQLite
    from src.db.database import Database
    return Database()
