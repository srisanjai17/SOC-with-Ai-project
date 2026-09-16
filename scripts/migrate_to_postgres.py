#!/usr/bin/env python3
"""
SOC with AI — SQLite → PostgreSQL Migration Script

Migrates all data from the local SQLite database to PostgreSQL.

Usage:
  python scripts/migrate_to_postgres.py
  python scripts/migrate_to_postgres.py --dsn postgresql://user:pass@localhost:5432/soc_db
  python scripts/migrate_to_postgres.py --dsn postgresql://user:pass@localhost:5432/soc_db --dry-run

Requires:
  pip install psycopg2-binary
"""

import argparse
import json
import os
import sys
import time

# Add project root to path
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))


def migrate(dsn: str, dry_run: bool = False):
    """Run the migration."""
    print("=" * 70)
    print("  SOC with AI — SQLite → PostgreSQL Migration")
    print("=" * 70)

    # 1. Connect to SQLite
    print("\n[1] Connecting to SQLite...")
    from src.db.database import Database
    sqlite_db = Database()
    sqlite_db.init()

    health = sqlite_db.get_health()
    counts = health.get("counts", {})
    total_rows = sum(counts.values())
    print(f"    SQLite: {health.get('size_mb', 0)} MB, {total_rows} total rows")
    for table, count in counts.items():
        print(f"      {table}: {count}")

    if total_rows == 0:
        print("\n    SQLite database is empty. Nothing to migrate.")
        return

    if dry_run:
        print("\n    [DRY RUN] Would migrate the above data.")
        return

    # 2. Connect to PostgreSQL
    print(f"\n[2] Connecting to PostgreSQL...")
    print(f"    DSN: {dsn.split('@')[-1] if '@' in dsn else dsn}")
    from src.db.postgres import PostgresDatabase
    pg_db = PostgresDatabase(dsn)

    # 3. Initialize PostgreSQL schema
    print("\n[3] Creating PostgreSQL schema...")
    pg_db.init()
    pg_health = pg_db.get_health()
    print(f"    Status: {pg_health.get('status')}")

    # 4. Migrate each table
    tables = [
        ("alerts", "alert_id"),
        ("feedback", "alert_id"),
        ("traffic_logs", None),
        ("file_scans", "transfer_id"),
        ("incidents", "incident_id"),
        ("audit_log", None),
    ]

    total_migrated = 0
    start_time = time.time()

    for table_name, id_column in tables:
        print(f"\n[4.{tables.index((table_name, id_column))+1}] Migrating {table_name}...")
        count = counts.get(table_name, 0)

        if count == 0:
            print(f"    Skipped (0 rows)")
            continue

        # Read all rows from SQLite
        with sqlite_db.cursor() as cur:
            cur.execute(f"SELECT * FROM {table_name}")
            rows = [dict(row) for row in cur.fetchall()]

        # Insert into PostgreSQL in batches
        batch_size = 500
        migrated = 0
        for i in range(0, len(rows), batch_size):
            batch = rows[i:i + batch_size]
            try:
                # Get insert function
                insert_fn = {
                    "alerts": pg_db.insert_alerts_batch,
                    "feedback": _insert_feedback_batch,
                    "traffic_logs": pg_db.insert_traffic_batch,
                    "file_scans": _insert_file_scans_batch,
                    "incidents": _insert_incidents_batch,
                    "audit_log": _insert_audit_batch,
                }[table_name]
                insert_fn(pg_db, batch)
                migrated += len(batch)
                print(f"    {migrated}/{count} rows migrated", end="\r")
            except Exception as e:
                print(f"\n    ERROR migrating batch: {e}")
                # Try row by row
                for row in batch:
                    try:
                        _insert_single(pg_db, table_name, row)
                        migrated += 1
                    except Exception as e2:
                        print(f"    Skipping row: {e2}")

        print(f"    {migrated}/{count} rows migrated ")
        total_migrated += migrated

    elapsed = time.time() - start_time

    # 5. Verify
    print(f"\n[5] Verifying migration...")
    pg_health = pg_db.get_health()
    pg_counts = pg_health.get("counts", {})
    for table, count in pg_counts.items():
        print(f"    {table}: {count} rows")

    # 6. Summary
    print(f"\n{'=' * 70}")
    print(f"  MIGRATION COMPLETE")
    print(f"  Rows migrated: {total_migrated}")
    print(f"  Time elapsed: {elapsed:.1f}s")
    print(f"  PostgreSQL: {pg_health.get('size', 'unknown')}")
    print(f"")
    print(f"  To use PostgreSQL, set this environment variable:")
    print(f"    export DATABASE_URL=\"{dsn}\"")
    print(f"")
    print(f"  Or add to docker-compose.yml:")
    print(f"    environment:")
    print(f"      - DATABASE_URL={dsn}")
    print(f"{'=' * 70}")


def _insert_feedback_batch(pg_db, batch):
    with pg_db.cursor() as cur:
        rows = [(
            f.get("alert_id", ""),
            1 if f.get("is_true_positive") else 0,
            f.get("analyst_id", "unknown"),
            f.get("note", ""),
            f.get("composite_score", 5.0),
            f.get("timestamp", 0),
        ) for f in batch]
        cur.executemany(
            """INSERT INTO feedback (alert_id, is_true_positive, analyst_id, note, composite_score, timestamp)
               VALUES (%s, %s, %s, %s, %s, %s)""",
            rows,
        )


def _insert_file_scans_batch(pg_db, batch):
    with pg_db.cursor() as cur:
        rows = [(
            s.get("transfer_id", ""), s.get("src_ip", ""), s.get("dst_ip", ""),
            s.get("file_name", ""), s.get("file_type", ""), s.get("file_size", 0),
            s.get("protocol", ""), s.get("verdict", "unknown"),
            s.get("malware_type", "none"), s.get("confidence", 0.0),
            s.get("risk_score", 0.0), json.dumps(s.get("matched_rules", [])),
            s.get("scan_time_ms", 0), s.get("timestamp", 0),
        ) for s in batch]
        cur.executemany(
            """INSERT INTO file_scans (transfer_id, src_ip, dst_ip, file_name, file_type,
               file_size, protocol, verdict, malware_type, confidence, risk_score,
               matched_rules, scan_time_ms, timestamp)
               VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
               ON CONFLICT (transfer_id) DO NOTHING""",
            rows,
        )


def _insert_incidents_batch(pg_db, batch):
    with pg_db.cursor() as cur:
        rows = [(
            i.get("incident_id", ""), i.get("alert_id", ""), i.get("title", ""),
            i.get("severity", "P3"), i.get("status", "OPEN"),
            i.get("playbook", ""), json.dumps(i.get("containment_steps", [])),
            i.get("created_at", 0),
        ) for i in batch]
        cur.executemany(
            """INSERT INTO incidents (incident_id, alert_id, title, severity, status,
               playbook, containment_steps, created_at)
               VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
               ON CONFLICT (incident_id) DO NOTHING""",
            rows,
        )


def _insert_audit_batch(pg_db, batch):
    with pg_db.cursor() as cur:
        rows = [(
            e.get("action", ""), e.get("user_id", ""), e.get("username", ""),
            e.get("ip_address", ""), e.get("resource_type", ""),
            e.get("resource_id", ""), json.dumps(e.get("detail", {})),
            e.get("timestamp", 0),
        ) for e in batch]
        cur.executemany(
            """INSERT INTO audit_log (action, user_id, username, ip_address,
               resource_type, resource_id, detail, timestamp)
               VALUES (%s, %s, %s, %s, %s, %s, %s, %s)""",
            rows,
        )


def _insert_single(pg_db, table_name, row):
    """Fallback: insert a single row."""
    fn_map = {
        "alerts": lambda: pg_db.insert_alert(row),
        "feedback": lambda: pg_db.insert_feedback(row),
        "traffic_logs": lambda: pg_db.insert_traffic_log(row),
        "file_scans": lambda: pg_db.insert_file_scan(row),
        "incidents": lambda: pg_db.insert_incident(row),
        "audit_log": lambda: pg_db.insert_audit_log(row),
    }
    fn_map[table_name]()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Migrate SOC SQLite DB to PostgreSQL")
    parser.add_argument(
        "--dsn",
        default=os.environ.get("DATABASE_URL", "postgresql://soc:soc_password@localhost:5432/soc_db"),
        help="PostgreSQL connection string",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Show what would be migrated without actually migrating",
    )
    args = parser.parse_args()
    migrate(args.dsn, args.dry_run)
