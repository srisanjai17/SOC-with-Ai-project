"""
SOC with AI — Database Engine

SQLite backend with WAL mode for concurrent reads.
Provides connection pooling, schema migration, and query helpers.
"""

import sqlite3
import json
import time
import threading
import os
import logging
from contextlib import contextmanager
from typing import Optional, Any

logger = logging.getLogger("soc.db")

# Default database path
DEFAULT_DB_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(__file__))),
    "data", "soc.db"
)


class Database:
    """SQLite database with connection pooling and schema management."""

    def __init__(self, db_path: str = ""):
        self.db_path = db_path or DEFAULT_DB_PATH
        self._local = threading.local()
        self._initialized = False
        self._lock = threading.Lock()

    def _get_conn(self) -> sqlite3.Connection:
        """Get a thread-local connection."""
        if not hasattr(self._local, "conn") or self._local.conn is None:
            os.makedirs(os.path.dirname(self.db_path), exist_ok=True)
            conn = sqlite3.connect(self.db_path, timeout=10)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
            conn.execute("PRAGMA foreign_keys=ON")
            conn.execute("PRAGMA cache_size=-64000")  # 64MB cache
            self._local.conn = conn
        return self._local.conn

    @contextmanager
    def cursor(self):
        """Context manager for database cursor with auto-commit."""
        conn = self._get_conn()
        cur = conn.cursor()
        try:
            yield cur
            conn.commit()
        except Exception as exc:
            logger.error(f"Error in database: {exc}")
            conn.rollback()
            raise

    def init(self):
        """Initialize database schema."""
        if self._initialized:
            return

        with self._lock:
            if self._initialized:
                return

            with self.cursor() as cur:
                cur.executescript(SCHEMA)

            self._initialized = True
            logger.info(f"Database initialized at {self.db_path}")

    #  Alert Operations 

    def insert_alert(self, alert: dict) -> int:
        """Insert an alert and return its ID."""
        with self.cursor() as cur:
            cur.execute(
                """INSERT INTO alerts (
                    alert_id, title, description, source, severity, category,
                    source_ip, dest_ip, hostname, user, confidence,
                    asset_criticality, composite_score, action, explanation,
                    shap_factors, mitre_technique, threat_intel_match,
                    correlated_group, raw_data
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    alert.get("alert_id", ""),
                    alert.get("title", ""),
                    alert.get("description", ""),
                    alert.get("source", ""),
                    alert.get("severity", "medium"),
                    alert.get("category", "unknown"),
                    alert.get("source_ip", ""),
                    alert.get("dest_ip", ""),
                    alert.get("hostname", ""),
                    alert.get("user", ""),
                    alert.get("confidence", 0.0),
                    alert.get("asset_criticality", 0.5),
                    alert.get("composite_score", 5.0),
                    alert.get("action", "monitor"),
                    alert.get("explanation", ""),
                    json.dumps(alert.get("shap_factors", {})),
                    alert.get("mitre_technique", ""),
                    1 if alert.get("threat_intel_match") else 0,
                    alert.get("correlated_group", ""),
                    json.dumps(alert.get("raw_data", {})),
                ),
            )
            return cur.lastrowid

    def insert_alerts_batch(self, alerts: list[dict]) -> int:
        """Insert multiple alerts in a batch. Returns count inserted."""
        with self.cursor() as cur:
            rows = []
            for a in alerts:
                rows.append((
                    a.get("alert_id", ""),
                    a.get("title", ""),
                    a.get("description", ""),
                    a.get("source", ""),
                    a.get("severity", "medium"),
                    a.get("category", "unknown"),
                    a.get("source_ip", ""),
                    a.get("dest_ip", ""),
                    a.get("hostname", ""),
                    a.get("user", ""),
                    a.get("confidence", 0.0),
                    a.get("asset_criticality", 0.5),
                    a.get("composite_score", 5.0),
                    a.get("action", "monitor"),
                    a.get("explanation", ""),
                    json.dumps(a.get("shap_factors", {})),
                    a.get("mitre_technique", ""),
                    1 if a.get("threat_intel_match") else 0,
                    a.get("correlated_group", ""),
                    json.dumps(a.get("raw_data", {})),
                ))
            cur.executemany(
                """INSERT OR IGNORE INTO alerts (
                    alert_id, title, description, source, severity, category,
                    source_ip, dest_ip, hostname, user, confidence,
                    asset_criticality, composite_score, action, explanation,
                    shap_factors, mitre_technique, threat_intel_match,
                    correlated_group, raw_data
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                rows,
            )
            return len(rows)

    def get_alerts(
        self,
        limit: int = 50,
        offset: int = 0,
        severity: str = "",
        action: str = "",
        source_ip: str = "",
        search: str = "",
        order_by: str = "composite_score DESC",
    ) -> dict:
        """Get alerts with filtering, pagination, and search."""
        conditions = []
        params = []

        if severity:
            conditions.append("severity = ?")
            params.append(severity)
        if action:
            conditions.append("action = ?")
            params.append(action)
        if source_ip:
            conditions.append("source_ip = ?")
            params.append(source_ip)
        if search:
            conditions.append(
                "(title LIKE ? OR description LIKE ? OR source_ip LIKE ? OR hostname LIKE ?)"
            )
            s = f"%{search}%"
            params.extend([s, s, s, s])

        where = " AND ".join(conditions) if conditions else "1=1"

        with self.cursor() as cur:
            # Total count
            cur.execute(f"SELECT COUNT(*) FROM alerts WHERE {where}", params)
            total = cur.fetchone()[0]

            # Fetch page
            cur.execute(
                f"SELECT * FROM alerts WHERE {where} ORDER BY {order_by} LIMIT ? OFFSET ?",
                params + [limit, offset],
            )
            rows = [dict(row) for row in cur.fetchall()]

            # Parse JSON fields
            for row in rows:
                try:
                    row["shap_factors"] = json.loads(row.get("shap_factors") or "{}")
                except (json.JSONDecodeError, TypeError) as exc:
                    logger.warning("Validation/parse error: %s" % exc)
                    row["shap_factors"] = {}
                try:
                    row["raw_data"] = json.loads(row.get("raw_data") or "{}")
                except (json.JSONDecodeError, TypeError) as exc:
                    logger.warning("Validation/parse error: %s" % exc)
                    row["raw_data"] = {}

        return {"alerts": rows, "total": total, "limit": limit, "offset": offset}

    def get_alert_stats(self) -> dict:
        """Get alert statistics."""
        with self.cursor() as cur:
            cur.execute("SELECT COUNT(*) FROM alerts")
            total = cur.fetchone()[0]

            cur.execute("SELECT severity, COUNT(*) FROM alerts GROUP BY severity")
            by_severity = dict(cur.fetchall())

            cur.execute("SELECT action, COUNT(*) FROM alerts GROUP BY action")
            by_action = dict(cur.fetchall())

            cur.execute("SELECT source, COUNT(*) FROM alerts GROUP BY source")
            by_source = dict(cur.fetchall())

            cur.execute("SELECT AVG(composite_score) FROM alerts")
            avg_score = cur.fetchone()[0] or 0

        return {
            "total": total,
            "by_severity": by_severity,
            "by_action": by_action,
            "by_source": by_source,
            "avg_composite_score": round(avg_score, 2),
        }

    #  Feedback Operations 

    def insert_feedback(self, feedback: dict) -> int:
        """Insert analyst feedback."""
        with self.cursor() as cur:
            cur.execute(
                """INSERT INTO feedback (
                    alert_id, is_true_positive, analyst_id, note,
                    composite_score, timestamp
                ) VALUES (?, ?, ?, ?, ?, ?)""",
                (
                    feedback.get("alert_id", ""),
                    1 if feedback.get("is_true_positive") else 0,
                    feedback.get("analyst_id", "unknown"),
                    feedback.get("note", ""),
                    feedback.get("composite_score", 5.0),
                    feedback.get("timestamp", time.time()),
                ),
            )
            return cur.lastrowid

    def get_feedback_stats(self) -> dict:
        """Get feedback statistics."""
        with self.cursor() as cur:
            cur.execute("SELECT COUNT(*) FROM feedback")
            total = cur.fetchone()[0]

            cur.execute("SELECT COUNT(*) FROM feedback WHERE is_true_positive = 1")
            true_positives = cur.fetchone()[0]

            cur.execute("SELECT COUNT(*) FROM feedback WHERE is_true_positive = 0")
            false_positives = cur.fetchone()[0]

            rate = true_positives / max(total, 1)

        return {
            "total": total,
            "true_positives": true_positives,
            "false_positives": false_positives,
            "agreement_rate": round(rate, 3),
        }

    #  Traffic Log Operations 

    def insert_traffic_log(self, log: dict) -> int:
        """Insert a traffic log entry."""
        with self.cursor() as cur:
            cur.execute(
                """INSERT INTO traffic_logs (
                    src_ip, dst_ip, src_port, dst_port, protocol,
                    length, is_suspicious, threat_type, threat_score,
                    classification, timestamp
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    log.get("src_ip", ""),
                    log.get("dst_ip", ""),
                    log.get("src_port", 0),
                    log.get("dst_port", 0),
                    log.get("protocol", "TCP"),
                    log.get("length", 0),
                    1 if log.get("is_suspicious") else 0,
                    log.get("threat_type", ""),
                    log.get("threat_score", 0.0),
                    log.get("classification", "normal"),
                    log.get("timestamp", time.time()),
                ),
            )
            return cur.lastrowid

    def insert_traffic_batch(self, logs: list[dict]) -> int:
        """Insert multiple traffic logs in a batch."""
        with self.cursor() as cur:
            rows = [
                (
                    l.get("src_ip", ""), l.get("dst_ip", ""),
                    l.get("src_port", 0), l.get("dst_port", 0),
                    l.get("protocol", "TCP"), l.get("length", 0),
                    1 if l.get("is_suspicious") else 0,
                    l.get("threat_type", ""), l.get("threat_score", 0.0),
                    l.get("classification", "normal"),
                    l.get("timestamp", time.time()),
                )
                for l in logs
            ]
            cur.executemany(
                """INSERT INTO traffic_logs (
                    src_ip, dst_ip, src_port, dst_port, protocol,
                    length, is_suspicious, threat_type, threat_score,
                    classification, timestamp
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                rows,
            )
            return len(rows)

    def get_traffic_logs(
        self, limit: int = 100, threats_only: bool = False
    ) -> list[dict]:
        """Get traffic logs."""
        with self.cursor() as cur:
            where = "is_suspicious = 1" if threats_only else "1=1"
            cur.execute(
                f"SELECT * FROM traffic_logs WHERE {where} ORDER BY timestamp DESC LIMIT ?",
                (limit,),
            )
            return [dict(row) for row in cur.fetchall()]

    #  File Scan Operations 

    def insert_file_scan(self, scan: dict) -> int:
        """Insert a file scan result."""
        with self.cursor() as cur:
            cur.execute(
                """INSERT INTO file_scans (
                    transfer_id, src_ip, dst_ip, file_name, file_type,
                    file_size, protocol, verdict, malware_type,
                    confidence, risk_score, matched_rules, scan_time_ms,
                    timestamp
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    scan.get("transfer_id", ""),
                    scan.get("src_ip", ""),
                    scan.get("dst_ip", ""),
                    scan.get("file_name", ""),
                    scan.get("file_type", ""),
                    scan.get("file_size", 0),
                    scan.get("protocol", ""),
                    scan.get("verdict", "unknown"),
                    scan.get("malware_type", "none"),
                    scan.get("confidence", 0.0),
                    scan.get("risk_score", 0.0),
                    json.dumps(scan.get("matched_rules", [])),
                    scan.get("scan_time_ms", 0),
                    scan.get("timestamp", time.time()),
                ),
            )
            return cur.lastrowid

    def get_file_scans(self, limit: int = 50, verdict: str = "") -> list[dict]:
        """Get file scan results."""
        with self.cursor() as cur:
            if verdict:
                cur.execute(
                    "SELECT * FROM file_scans WHERE verdict = ? ORDER BY timestamp DESC LIMIT ?",
                    (verdict, limit),
                )
            else:
                cur.execute(
                    "SELECT * FROM file_scans ORDER BY timestamp DESC LIMIT ?",
                    (limit,),
                )
            rows = [dict(row) for row in cur.fetchall()]
            for row in rows:
                try:
                    row["matched_rules"] = json.loads(row.get("matched_rules") or "[]")
                except (json.JSONDecodeError, TypeError) as exc:
                    logger.warning("Validation/parse error: %s" % exc)
                    row["matched_rules"] = []
            return rows

    #  Incident Operations 

    def insert_incident(self, incident: dict) -> int:
        """Insert an incident."""
        with self.cursor() as cur:
            cur.execute(
                """INSERT INTO incidents (
                    incident_id, alert_id, title, severity, status,
                    playbook, containment_steps, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    incident.get("incident_id", ""),
                    incident.get("alert_id", ""),
                    incident.get("title", ""),
                    incident.get("severity", "P3"),
                    incident.get("status", "OPEN"),
                    incident.get("playbook", ""),
                    json.dumps(incident.get("containment_steps", [])),
                    incident.get("created_at", time.time()),
                ),
            )
            return cur.lastrowid

    def get_incidents(self, limit: int = 50, status: str = "") -> list[dict]:
        """Get incidents."""
        with self.cursor() as cur:
            if status:
                cur.execute(
                    "SELECT * FROM incidents WHERE status = ? ORDER BY created_at DESC LIMIT ?",
                    (status, limit),
                )
            else:
                cur.execute(
                    "SELECT * FROM incidents ORDER BY created_at DESC LIMIT ?",
                    (limit,),
                )
            rows = [dict(row) for row in cur.fetchall()]
            for row in rows:
                try:
                    row["containment_steps"] = json.loads(row.get("containment_steps") or "[]")
                except (json.JSONDecodeError, TypeError) as exc:
                    logger.warning("Validation/parse error: %s" % exc)
                    row["containment_steps"] = []
            return rows

    #  Audit Operations 

    def insert_audit_log(self, entry: dict) -> int:
        """Insert an audit log entry."""
        with self.cursor() as cur:
            cur.execute(
                """INSERT INTO audit_log (
                    action, user_id, username, ip_address,
                    resource_type, resource_id, detail, timestamp
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    entry.get("action", ""),
                    entry.get("user_id", ""),
                    entry.get("username", ""),
                    entry.get("ip_address", ""),
                    entry.get("resource_type", ""),
                    entry.get("resource_id", ""),
                    json.dumps(entry.get("detail", {})),
                    entry.get("timestamp", time.time()),
                ),
            )
            return cur.lastrowid

    def get_audit_log(self, limit: int = 100) -> list[dict]:
        """Get audit log entries."""
        with self.cursor() as cur:
            cur.execute(
                "SELECT * FROM audit_log ORDER BY timestamp DESC LIMIT ?",
                (limit,),
            )
            rows = [dict(row) for row in cur.fetchall()]
            for row in rows:
                try:
                    row["detail"] = json.loads(row.get("detail") or "{}")
                except (json.JSONDecodeError, TypeError) as exc:
                    logger.warning("Validation/parse error: %s" % exc)
                    row["detail"] = {}
            return rows

    #  Health & Stats 

    def get_health(self) -> dict:
        """Get database health status."""
        try:
            with self.cursor() as cur:
                cur.execute("SELECT COUNT(*) FROM alerts")
                alerts = cur.fetchone()[0]
                cur.execute("SELECT COUNT(*) FROM traffic_logs")
                traffic = cur.fetchone()[0]
                cur.execute("SELECT COUNT(*) FROM file_scans")
                scans = cur.fetchone()[0]
                cur.execute("SELECT COUNT(*) FROM incidents")
                incidents = cur.fetchone()[0]
                cur.execute("SELECT COUNT(*) FROM feedback")
                feedback = cur.fetchone()[0]
                cur.execute("SELECT COUNT(*) FROM audit_log")
                audit = cur.fetchone()[0]

            # Get database file size
            size_bytes = os.path.getsize(self.db_path) if os.path.exists(self.db_path) else 0
            size_mb = round(size_bytes / (1024 * 1024), 2)

            return {
                "status": "healthy",
                "path": self.db_path,
                "size_mb": size_mb,
                "counts": {
                    "alerts": alerts,
                    "traffic_logs": traffic,
                    "file_scans": scans,
                    "incidents": incidents,
                    "feedback": feedback,
                    "audit_log": audit,
                },
            }
        except Exception as e:
            logger.error("Unexpected error: %s" % e)
            return {"status": "error", "error": str(e)}


# Module-level singleton — auto-select backend based on DATABASE_URL
def _create_db():
    """Create the appropriate database backend."""
    from src.api.secrets import read_secret
    dsn = read_secret("database_url", "DATABASE_URL", "")
    if dsn and dsn.startswith("postgresql"):
        try:
            from src.db.postgres import PostgresDatabase
            logger.info(f"Using PostgreSQL backend")
            return PostgresDatabase(dsn)
        except ImportError as exc:
            logger.warning("psycopg2 not installed, falling back to SQLite")
            return Database()
    return Database()


db = _create_db()


def get_db():
    """Get the database singleton."""
    return db


# 
# Schema
# 

SCHEMA = """
-- Alerts table: stores triaged security alerts
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id TEXT UNIQUE NOT NULL,
    title TEXT NOT NULL,
    description TEXT DEFAULT '',
    source TEXT DEFAULT '',
    severity TEXT DEFAULT 'medium',
    category TEXT DEFAULT 'unknown',
    source_ip TEXT DEFAULT '',
    dest_ip TEXT DEFAULT '',
    hostname TEXT DEFAULT '',
    user TEXT DEFAULT '',
    confidence REAL DEFAULT 0.0,
    asset_criticality REAL DEFAULT 0.5,
    composite_score REAL DEFAULT 5.0,
    action TEXT DEFAULT 'monitor',
    explanation TEXT DEFAULT '',
    shap_factors TEXT DEFAULT '{}',
    mitre_technique TEXT DEFAULT '',
    threat_intel_match INTEGER DEFAULT 0,
    correlated_group TEXT DEFAULT '',
    raw_data TEXT DEFAULT '{}',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);
CREATE INDEX IF NOT EXISTS idx_alerts_action ON alerts(action);
CREATE INDEX IF NOT EXISTS idx_alerts_source_ip ON alerts(source_ip);
CREATE INDEX IF NOT EXISTS idx_alerts_score ON alerts(composite_score DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_created ON alerts(created_at DESC);

-- Feedback table: analyst TP/FP markings
CREATE TABLE IF NOT EXISTS feedback (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id TEXT NOT NULL,
    is_true_positive INTEGER NOT NULL,
    analyst_id TEXT DEFAULT 'unknown',
    note TEXT DEFAULT '',
    composite_score REAL DEFAULT 5.0,
    timestamp REAL DEFAULT 0,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_feedback_alert ON feedback(alert_id);
CREATE INDEX IF NOT EXISTS idx_feedback_analyst ON feedback(analyst_id);

-- Traffic logs: captured packet metadata
CREATE TABLE IF NOT EXISTS traffic_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    src_ip TEXT DEFAULT '',
    dst_ip TEXT DEFAULT '',
    src_port INTEGER DEFAULT 0,
    dst_port INTEGER DEFAULT 0,
    protocol TEXT DEFAULT 'TCP',
    length INTEGER DEFAULT 0,
    is_suspicious INTEGER DEFAULT 0,
    threat_type TEXT DEFAULT '',
    threat_score REAL DEFAULT 0.0,
    classification TEXT DEFAULT 'normal',
    timestamp REAL DEFAULT 0,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_traffic_src ON traffic_logs(src_ip);
CREATE INDEX IF NOT EXISTS idx_traffic_dst ON traffic_logs(dst_ip);
CREATE INDEX IF NOT EXISTS idx_traffic_suspicious ON traffic_logs(is_suspicious);
CREATE INDEX IF NOT EXISTS idx_traffic_time ON traffic_logs(timestamp DESC);

-- File scans: malware scan results
CREATE TABLE IF NOT EXISTS file_scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    transfer_id TEXT UNIQUE NOT NULL,
    src_ip TEXT DEFAULT '',
    dst_ip TEXT DEFAULT '',
    file_name TEXT DEFAULT '',
    file_type TEXT DEFAULT '',
    file_size INTEGER DEFAULT 0,
    protocol TEXT DEFAULT '',
    verdict TEXT DEFAULT 'unknown',
    malware_type TEXT DEFAULT 'none',
    confidence REAL DEFAULT 0.0,
    risk_score REAL DEFAULT 0.0,
    matched_rules TEXT DEFAULT '[]',
    scan_time_ms REAL DEFAULT 0,
    timestamp REAL DEFAULT 0,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_scans_verdict ON file_scans(verdict);
CREATE INDEX IF NOT EXISTS idx_scans_src ON file_scans(src_ip);
CREATE INDEX IF NOT EXISTS idx_scans_time ON file_scans(timestamp DESC);

-- Incidents: triggered by high-severity alerts
CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id TEXT UNIQUE NOT NULL,
    alert_id TEXT DEFAULT '',
    title TEXT DEFAULT '',
    severity TEXT DEFAULT 'P3',
    status TEXT DEFAULT 'OPEN',
    playbook TEXT DEFAULT '',
    containment_steps TEXT DEFAULT '[]',
    created_at REAL DEFAULT 0,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents(status);
CREATE INDEX IF NOT EXISTS idx_incidents_severity ON incidents(severity);
CREATE INDEX IF NOT EXISTS idx_incidents_time ON incidents(created_at DESC);

-- Audit log: all user actions
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    action TEXT DEFAULT '',
    user_id TEXT DEFAULT '',
    username TEXT DEFAULT '',
    ip_address TEXT DEFAULT '',
    resource_type TEXT DEFAULT '',
    resource_id TEXT DEFAULT '',
    detail TEXT DEFAULT '{}',
    timestamp REAL DEFAULT 0,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_log(action);
CREATE INDEX IF NOT EXISTS idx_audit_user ON audit_log(user_id);
CREATE INDEX IF NOT EXISTS idx_audit_time ON audit_log(timestamp DESC);
"""
