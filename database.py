"""
Database module for Secure File Transfer Monitoring System (SFTM).
Dual-Engine architecture supporting both SQLite (embedded/local) and PostgreSQL (enterprise).
"""

from contextlib import contextmanager
from datetime import datetime, timezone
import json
import logging
import os
from pathlib import Path
import sqlite3
from typing import Optional, List, Dict, Any, Union
import uuid

try:
    import psycopg2
    from psycopg2 import pool, extras
    POSTGRES_AVAILABLE = True
except ImportError:
    psycopg2 = None
    POSTGRES_AVAILABLE = False

from config import Config, DatabaseConfig


class PostgresConnectionWrapper:
    """Wrapper around a PostgreSQL connection to provide unified SQLite-compatible interface."""

    def __init__(self, raw_conn):
        self._conn = raw_conn

    def _translate_sql(self, sql: str) -> str:
        """Convert SQLite '?' placeholders to PostgreSQL '%s' placeholders."""
        # Replace ? with %s outside string literals
        parts = sql.split("'")
        for i in range(0, len(parts), 2):
            parts[i] = parts[i].replace("?", "%s")
        return "'".join(parts)

    def execute(self, sql: str, params: Optional[Union[tuple, list]] = None):
        """Execute query with automatic placeholder translation and unified cursor."""
        translated_sql = self._translate_sql(sql)
        cursor = self._conn.cursor(cursor_factory=extras.RealDictCursor)
        if params is not None:
            # Convert list to tuple if necessary
            params_tuple = tuple(params) if isinstance(params, list) else params
            cursor.execute(translated_sql, params_tuple)
        else:
            cursor.execute(translated_sql)
        return cursor

    def executescript(self, sql: str):
        """Execute multiple SQL statements."""
        cursor = self._conn.cursor()
        cursor.execute(sql)
        return cursor

    def commit(self):
        self._conn.commit()

    def rollback(self):
        self._conn.rollback()


class Database:
    """
    Dual-Engine database manager for SFTM.
    Supports PostgreSQL for high-scale enterprise deployments and SQLite for local deployments.
    """

    SCHEMA_VERSION = 2

    def __init__(self, db_path_or_config: Union[str, DatabaseConfig, Config] = "./data/monitor.db"):
        if isinstance(db_path_or_config, Config):
            self.config = db_path_or_config.database
        elif isinstance(db_path_or_config, DatabaseConfig):
            self.config = db_path_or_config
        elif isinstance(db_path_or_config, str):
            self.config = DatabaseConfig(path=db_path_or_config)
        else:
            self.config = DatabaseConfig()

        self.db_type = getattr(self.config, "db_type", "sqlite").lower()
        self.db_path = getattr(self.config, "path", "./data/monitor.db")
        self._pg_pool = None

        if self.db_type == "postgres":
            if not POSTGRES_AVAILABLE:
                logging.warning("psycopg2 is not installed. Falling back to SQLite backend.")
                self.db_type = "sqlite"
            else:
                self._init_postgres_pool()

        if self.db_type == "sqlite":
            self._init_sqlite_db()

    def _init_postgres_pool(self) -> None:
        """Initialize PostgreSQL connection pool and verify connectivity."""
        try:
            if self.config.url:
                self._pg_pool = pool.ThreadedConnectionPool(
                    minconn=1,
                    maxconn=getattr(self.config, "pool_size", 10),
                    dsn=self.config.url,
                )
            else:
                self._pg_pool = pool.ThreadedConnectionPool(
                    minconn=1,
                    maxconn=getattr(self.config, "pool_size", 10),
                    host=self.config.host,
                    port=self.config.port,
                    dbname=self.config.name,
                    user=self.config.user,
                    password=self.config.password,
                    sslmode=self.config.sslmode,
                )
            self._init_postgres_db()
            logging.info(f"Connected to PostgreSQL database: {self.config.name}@{self.config.host}:{self.config.port}")
        except Exception as e:
            logging.error(f"Failed to connect to PostgreSQL ({e}). Falling back to SQLite backend.")
            self.db_type = "sqlite"
            self._pg_pool = None
            self._init_sqlite_db()

    @contextmanager
    def connection(self):
        """Context manager for database connections across SQLite and PostgreSQL."""
        if self.db_type == "postgres" and self._pg_pool:
            raw_conn = self._pg_pool.getconn()
            wrapper = PostgresConnectionWrapper(raw_conn)
            try:
                yield wrapper
                wrapper.commit()
            except Exception as e:
                wrapper.rollback()
                raise e
            finally:
                self._pg_pool.putconn(raw_conn)
        else:
            conn = sqlite3.connect(self.db_path)
            conn.row_factory = sqlite3.Row
            try:
                yield conn
                conn.commit()
            except Exception as e:
                conn.rollback()
                raise e
            finally:
                conn.close()

    def _migrate_columns(self, conn) -> None:
        """Automatically add any missing columns to existing SQLite tables."""
        table_definitions = {
            "transfers": {
                "process_name": "TEXT",
                "session_id": "TEXT",
                "encryption_status": "TEXT",
                "hash_before": "TEXT",
                "hash_after": "TEXT",
                "filepath": "TEXT",
            },
            "alerts": {
                "destination_ip": "TEXT",
                "rule_name": "TEXT",
                "details_json": "TEXT",
                "protocol": "TEXT",
                "username": "TEXT",
                "filename": "TEXT",
                "source_ip": "TEXT",
            },
            "security_events": {
                "process_pid": "INTEGER",
                "process_path": "TEXT",
                "source_port": "INTEGER",
                "destination_port": "INTEGER",
                "risk_score": "INTEGER DEFAULT 0",
            },
            "detections": {
                "response_action": "TEXT DEFAULT 'ALERT'",
                "evidence_json": "TEXT",
                "metadata_json": "TEXT",
            },
            "purple_exercises": {
                "mitre_mapped": "INTEGER DEFAULT 0",
                "evidence_complete": "INTEGER DEFAULT 0",
                "details_json": "TEXT",
            },
            "incidents": {
                "analyst_notes": "TEXT",
                "conclusion": "TEXT",
                "metadata_json": "TEXT",
            },
        }

        for table_name, columns in table_definitions.items():
            try:
                cursor = conn.execute(f"PRAGMA table_info({table_name})")
                existing_cols = {row[1] for row in cursor.fetchall()}
                for col_name, col_type in columns.items():
                    if existing_cols and col_name not in existing_cols:
                        conn.execute(f"ALTER TABLE {table_name} ADD COLUMN {col_name} {col_type}")
            except Exception as e:
                logging.debug(f"Migration notice for {table_name}: {e}")

    def _init_sqlite_db(self) -> None:
        """Initialize SQLite database schema and indexes."""
        Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)

        with self.connection() as conn:
            conn.executescript("""
                -- File transfers table
                CREATE TABLE IF NOT EXISTS transfers (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    protocol TEXT NOT NULL,
                    source_ip TEXT,
                    destination_ip TEXT,
                    username TEXT,
                    filename TEXT NOT NULL,
                    filepath TEXT,
                    file_size INTEGER,
                    direction TEXT NOT NULL,
                    status TEXT NOT NULL,
                    encryption_status TEXT,
                    hash_before TEXT,
                    hash_after TEXT,
                    process_name TEXT,
                    session_id TEXT,
                    created_at TEXT DEFAULT CURRENT_TIMESTAMP
                );

                CREATE INDEX IF NOT EXISTS idx_transfers_timestamp ON transfers(timestamp);
                CREATE INDEX IF NOT EXISTS idx_transfers_username ON transfers(username);
                CREATE INDEX IF NOT EXISTS idx_transfers_protocol ON transfers(protocol);
                CREATE INDEX IF NOT EXISTS idx_transfers_status ON transfers(status);
                CREATE INDEX IF NOT EXISTS idx_transfers_source_ip ON transfers(source_ip);

                -- Alerts log table
                CREATE TABLE IF NOT EXISTS alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    category TEXT NOT NULL,
                    message TEXT NOT NULL,
                    source_ip TEXT,
                    destination_ip TEXT,
                    username TEXT,
                    filename TEXT,
                    protocol TEXT,
                    rule_name TEXT,
                    acknowledged INTEGER DEFAULT 0,
                    acknowledged_by TEXT,
                    acknowledged_at TEXT,
                    details_json TEXT,
                    created_at TEXT DEFAULT CURRENT_TIMESTAMP
                );

                CREATE INDEX IF NOT EXISTS idx_alerts_timestamp ON alerts(timestamp);
                CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);
                CREATE INDEX IF NOT EXISTS idx_alerts_acknowledged ON alerts(acknowledged);
                CREATE INDEX IF NOT EXISTS idx_alerts_category ON alerts(category);
                CREATE INDEX IF NOT EXISTS idx_alerts_username ON alerts(username);

                -- Security events table
                CREATE TABLE IF NOT EXISTS security_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT UNIQUE NOT NULL,
                    timestamp TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    source TEXT NOT NULL,
                    action TEXT NOT NULL,
                    username TEXT,
                    process_name TEXT,
                    process_pid INTEGER,
                    process_path TEXT,
                    source_ip TEXT,
                    destination_ip TEXT,
                    source_port INTEGER,
                    destination_port INTEGER,
                    protocol TEXT,
                    filename TEXT,
                    filepath TEXT,
                    file_size INTEGER,
                    hash_before TEXT,
                    hash_after TEXT,
                    status TEXT,
                    result TEXT,
                    severity TEXT DEFAULT 'medium',
                    risk_score INTEGER DEFAULT 0,
                    metadata_json TEXT,
                    created_at TEXT DEFAULT CURRENT_TIMESTAMP
                );

                CREATE INDEX IF NOT EXISTS idx_security_events_timestamp ON security_events(timestamp);
                CREATE INDEX IF NOT EXISTS idx_security_events_event_type ON security_events(event_type);
                CREATE INDEX IF NOT EXISTS idx_security_events_source ON security_events(source);
                CREATE INDEX IF NOT EXISTS idx_security_events_event_id ON security_events(event_id);
                CREATE INDEX IF NOT EXISTS idx_security_events_username ON security_events(username);
                CREATE INDEX IF NOT EXISTS idx_security_events_source_ip ON security_events(source_ip);
                CREATE INDEX IF NOT EXISTS idx_security_events_hash_after ON security_events(hash_after);
                CREATE INDEX IF NOT EXISTS idx_security_events_severity ON security_events(severity);

                -- Detections table
                CREATE TABLE IF NOT EXISTS detections (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    detection_id TEXT UNIQUE NOT NULL,
                    rule_id TEXT NOT NULL,
                    rule_name TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    category TEXT NOT NULL,
                    risk_score INTEGER NOT NULL,
                    mitre_tactic TEXT,
                    mitre_technique TEXT,
                    message TEXT NOT NULL,
                    response_action TEXT DEFAULT 'ALERT',
                    evidence_json TEXT,
                    metadata_json TEXT,
                    acknowledged INTEGER DEFAULT 0,
                    acknowledged_by TEXT,
                    acknowledged_at TEXT,
                    created_at TEXT DEFAULT CURRENT_TIMESTAMP
                );

                CREATE INDEX IF NOT EXISTS idx_detections_timestamp ON detections(timestamp);
                CREATE INDEX IF NOT EXISTS idx_detections_rule_id ON detections(rule_id);
                CREATE INDEX IF NOT EXISTS idx_detections_severity ON detections(severity);
                CREATE INDEX IF NOT EXISTS idx_detections_mitre_technique ON detections(mitre_technique);
                CREATE INDEX IF NOT EXISTS idx_detections_mitre_tactic ON detections(mitre_tactic);

                -- Purple exercises table
                CREATE TABLE IF NOT EXISTS purple_exercises (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    scenario_id TEXT NOT NULL,
                    scenario_name TEXT NOT NULL,
                    mitre_tactic TEXT NOT NULL,
                    mitre_technique TEXT NOT NULL,
                    expected_rule_id TEXT NOT NULL,
                    expected_detections INTEGER DEFAULT 1,
                    observed_detections INTEGER DEFAULT 0,
                    detected INTEGER DEFAULT 0,
                    alert_severity TEXT,
                    mitre_mapped INTEGER DEFAULT 0,
                    evidence_complete INTEGER DEFAULT 0,
                    result TEXT NOT NULL,
                    details_json TEXT,
                    created_at TEXT DEFAULT CURRENT_TIMESTAMP
                );

                CREATE INDEX IF NOT EXISTS idx_purple_exercises_timestamp ON purple_exercises(timestamp);
                CREATE INDEX IF NOT EXISTS idx_purple_exercises_scenario_id ON purple_exercises(scenario_id);
                CREATE INDEX IF NOT EXISTS idx_purple_exercises_result ON purple_exercises(result);

                -- Security incidents table
                CREATE TABLE IF NOT EXISTS incidents (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    incident_id TEXT UNIQUE NOT NULL,
                    title TEXT NOT NULL,
                    timestamp_start TEXT NOT NULL,
                    timestamp_end TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    status TEXT DEFAULT 'open',
                    risk_score INTEGER DEFAULT 75,
                    primary_user TEXT,
                    primary_source_ip TEXT,
                    primary_destination_ip TEXT,
                    detection_rules_json TEXT,
                    mitre_tactics_json TEXT,
                    mitre_techniques_json TEXT,
                    evidence_json TEXT,
                    timeline_json TEXT,
                    analyst_notes TEXT,
                    conclusion TEXT,
                    metadata_json TEXT,
                    created_at TEXT DEFAULT CURRENT_TIMESTAMP
                );

                CREATE INDEX IF NOT EXISTS idx_incidents_timestamp_start ON incidents(timestamp_start);
                CREATE INDEX IF NOT EXISTS idx_incidents_severity ON incidents(severity);
                CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents(status);
                CREATE INDEX IF NOT EXISTS idx_incidents_primary_user ON incidents(primary_user);
                CREATE INDEX IF NOT EXISTS idx_incidents_incident_id ON incidents(incident_id);
            """)
            self._migrate_columns(conn)

    def _init_postgres_db(self) -> None:
        """Initialize PostgreSQL schema and performance indexes."""
        with self.connection() as conn:
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS transfers (
                    id BIGSERIAL PRIMARY KEY,
                    timestamp TIMESTAMPTZ NOT NULL,
                    protocol VARCHAR(32) NOT NULL,
                    source_ip VARCHAR(64),
                    destination_ip VARCHAR(64),
                    username VARCHAR(128),
                    filename VARCHAR(512) NOT NULL,
                    filepath TEXT,
                    file_size BIGINT,
                    direction VARCHAR(16) NOT NULL,
                    status VARCHAR(32) NOT NULL,
                    encryption_status VARCHAR(64),
                    hash_before VARCHAR(128),
                    hash_after VARCHAR(128),
                    process_name VARCHAR(128),
                    session_id VARCHAR(128),
                    created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP
                );

                CREATE INDEX IF NOT EXISTS idx_transfers_timestamp ON transfers(timestamp);
                CREATE INDEX IF NOT EXISTS idx_transfers_username ON transfers(username);
                CREATE INDEX IF NOT EXISTS idx_transfers_protocol ON transfers(protocol);
                CREATE INDEX IF NOT EXISTS idx_transfers_status ON transfers(status);
                CREATE INDEX IF NOT EXISTS idx_transfers_source_ip ON transfers(source_ip);

                CREATE TABLE IF NOT EXISTS alerts (
                    id BIGSERIAL PRIMARY KEY,
                    timestamp TIMESTAMPTZ NOT NULL,
                    severity VARCHAR(32) NOT NULL,
                    category VARCHAR(64) NOT NULL,
                    message TEXT NOT NULL,
                    source_ip VARCHAR(64),
                    destination_ip VARCHAR(64),
                    username VARCHAR(128),
                    filename VARCHAR(512),
                    protocol VARCHAR(32),
                    rule_name VARCHAR(128),
                    acknowledged BOOLEAN DEFAULT FALSE,
                    acknowledged_by VARCHAR(128),
                    acknowledged_at TIMESTAMPTZ,
                    details_json TEXT,
                    created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP
                );

                CREATE INDEX IF NOT EXISTS idx_alerts_timestamp ON alerts(timestamp);
                CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);
                CREATE INDEX IF NOT EXISTS idx_alerts_acknowledged ON alerts(acknowledged);
                CREATE INDEX IF NOT EXISTS idx_alerts_category ON alerts(category);
                CREATE INDEX IF NOT EXISTS idx_alerts_username ON alerts(username);

                CREATE TABLE IF NOT EXISTS security_events (
                    id BIGSERIAL PRIMARY KEY,
                    event_id VARCHAR(64) UNIQUE NOT NULL,
                    timestamp TIMESTAMPTZ NOT NULL,
                    event_type VARCHAR(64) NOT NULL,
                    source VARCHAR(64) NOT NULL,
                    action VARCHAR(64) NOT NULL,
                    username VARCHAR(128),
                    process_name VARCHAR(128),
                    process_pid INTEGER,
                    process_path TEXT,
                    source_ip VARCHAR(64),
                    destination_ip VARCHAR(64),
                    source_port INTEGER,
                    destination_port INTEGER,
                    protocol VARCHAR(32),
                    filename VARCHAR(512),
                    filepath TEXT,
                    file_size BIGINT,
                    hash_before VARCHAR(128),
                    hash_after VARCHAR(128),
                    status VARCHAR(32),
                    result VARCHAR(32),
                    severity VARCHAR(32) DEFAULT 'medium',
                    risk_score INTEGER DEFAULT 0,
                    metadata_json TEXT,
                    created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP
                );

                CREATE INDEX IF NOT EXISTS idx_security_events_timestamp ON security_events(timestamp);
                CREATE INDEX IF NOT EXISTS idx_security_events_event_type ON security_events(event_type);
                CREATE INDEX IF NOT EXISTS idx_security_events_source ON security_events(source);
                CREATE INDEX IF NOT EXISTS idx_security_events_event_id ON security_events(event_id);
                CREATE INDEX IF NOT EXISTS idx_security_events_username ON security_events(username);
                CREATE INDEX IF NOT EXISTS idx_security_events_source_ip ON security_events(source_ip);
                CREATE INDEX IF NOT EXISTS idx_security_events_hash_after ON security_events(hash_after);
                CREATE INDEX IF NOT EXISTS idx_security_events_severity ON security_events(severity);

                CREATE TABLE IF NOT EXISTS detections (
                    id BIGSERIAL PRIMARY KEY,
                    detection_id VARCHAR(64) UNIQUE NOT NULL,
                    rule_id VARCHAR(64) NOT NULL,
                    rule_name VARCHAR(128) NOT NULL,
                    timestamp TIMESTAMPTZ NOT NULL,
                    severity VARCHAR(32) NOT NULL,
                    category VARCHAR(64) NOT NULL,
                    risk_score INTEGER NOT NULL,
                    mitre_tactic VARCHAR(64),
                    mitre_technique VARCHAR(64),
                    message TEXT NOT NULL,
                    response_action VARCHAR(64) DEFAULT 'ALERT',
                    evidence_json TEXT,
                    metadata_json TEXT,
                    acknowledged BOOLEAN DEFAULT FALSE,
                    acknowledged_by VARCHAR(128),
                    acknowledged_at TIMESTAMPTZ,
                    created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP
                );

                CREATE INDEX IF NOT EXISTS idx_detections_timestamp ON detections(timestamp);
                CREATE INDEX IF NOT EXISTS idx_detections_rule_id ON detections(rule_id);
                CREATE INDEX IF NOT EXISTS idx_detections_severity ON detections(severity);
                CREATE INDEX IF NOT EXISTS idx_detections_mitre_technique ON detections(mitre_technique);
                CREATE INDEX IF NOT EXISTS idx_detections_mitre_tactic ON detections(mitre_tactic);

                CREATE TABLE IF NOT EXISTS purple_exercises (
                    id BIGSERIAL PRIMARY KEY,
                    timestamp TIMESTAMPTZ NOT NULL,
                    scenario_id VARCHAR(64) NOT NULL,
                    scenario_name VARCHAR(128) NOT NULL,
                    mitre_tactic VARCHAR(64) NOT NULL,
                    mitre_technique VARCHAR(64) NOT NULL,
                    expected_rule_id VARCHAR(64) NOT NULL,
                    expected_detections INTEGER DEFAULT 1,
                    observed_detections INTEGER DEFAULT 0,
                    detected BOOLEAN DEFAULT FALSE,
                    alert_severity VARCHAR(32),
                    mitre_mapped BOOLEAN DEFAULT FALSE,
                    evidence_complete BOOLEAN DEFAULT FALSE,
                    result VARCHAR(32) NOT NULL,
                    details_json TEXT,
                    created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP
                );

                CREATE INDEX IF NOT EXISTS idx_purple_exercises_timestamp ON purple_exercises(timestamp);
                CREATE INDEX IF NOT EXISTS idx_purple_exercises_scenario_id ON purple_exercises(scenario_id);
                CREATE INDEX IF NOT EXISTS idx_purple_exercises_result ON purple_exercises(result);

                CREATE TABLE IF NOT EXISTS incidents (
                    id BIGSERIAL PRIMARY KEY,
                    incident_id VARCHAR(64) UNIQUE NOT NULL,
                    title TEXT NOT NULL,
                    timestamp_start TIMESTAMPTZ NOT NULL,
                    timestamp_end TIMESTAMPTZ NOT NULL,
                    severity VARCHAR(32) NOT NULL,
                    status VARCHAR(32) DEFAULT 'open',
                    risk_score INTEGER DEFAULT 75,
                    primary_user VARCHAR(128),
                    primary_source_ip VARCHAR(64),
                    primary_destination_ip VARCHAR(64),
                    detection_rules_json TEXT,
                    mitre_tactics_json TEXT,
                    mitre_techniques_json TEXT,
                    evidence_json TEXT,
                    timeline_json TEXT,
                    analyst_notes TEXT,
                    conclusion TEXT,
                    metadata_json TEXT,
                    created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP
                );

                CREATE INDEX IF NOT EXISTS idx_incidents_timestamp_start ON incidents(timestamp_start);
                CREATE INDEX IF NOT EXISTS idx_incidents_severity ON incidents(severity);
                CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents(status);
                CREATE INDEX IF NOT EXISTS idx_incidents_primary_user ON incidents(primary_user);
                CREATE INDEX IF NOT EXISTS idx_incidents_incident_id ON incidents(incident_id);
            """)

    def add_transfer(self, transfer: Dict[str, Any]) -> int:
        """Record a file transfer."""
        with self.connection() as conn:
            cursor = conn.execute("""
                INSERT INTO transfers (
                    timestamp, protocol, source_ip, destination_ip, username,
                    filename, filepath, file_size, direction, status,
                    encryption_status, hash_before, hash_after, process_name, session_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                transfer.get("timestamp", datetime.now(timezone.utc).isoformat()),
                transfer.get("protocol"),
                transfer.get("source_ip"),
                transfer.get("destination_ip"),
                transfer.get("username"),
                transfer.get("filename"),
                transfer.get("filepath"),
                transfer.get("file_size"),
                transfer.get("direction"),
                transfer.get("status"),
                transfer.get("encryption_status"),
                transfer.get("hash_before"),
                transfer.get("hash_after"),
                transfer.get("process_name"),
                transfer.get("session_id"),
            ))
            return getattr(cursor, "lastrowid", 1) or 1

    def get_recent_transfers(self, limit: int = 50, protocol: Optional[str] = None) -> List[Dict[str, Any]]:
        """Get recent file transfers."""
        with self.connection() as conn:
            if protocol:
                cursor = conn.execute("""
                    SELECT * FROM transfers
                    WHERE protocol = ?
                    ORDER BY timestamp DESC
                    LIMIT ?
                """, (protocol, limit))
            else:
                cursor = conn.execute("""
                    SELECT * FROM transfers
                    ORDER BY timestamp DESC
                    LIMIT ?
                """, (limit,))
            return [dict(row) for row in cursor.fetchall()]

    def get_transfers_by_user(self, username: str, limit: int = 100) -> List[Dict[str, Any]]:
        """Get transfers for a specific user."""
        with self.connection() as conn:
            cursor = conn.execute("""
                SELECT * FROM transfers
                WHERE username = ?
                ORDER BY timestamp DESC
                LIMIT ?
            """, (username, limit))
            return [dict(row) for row in cursor.fetchall()]

    def add_alert(self, alert: Dict[str, Any]) -> int:
        """Record a security alert."""
        details = alert.get("details", {})
        details_json = json.dumps(details) if isinstance(details, (dict, list)) else details

        with self.connection() as conn:
            cursor = conn.execute("""
                INSERT INTO alerts (
                    timestamp, severity, category, message, source_ip,
                    destination_ip, username, filename, protocol, rule_name, details_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                alert.get("timestamp", datetime.now(timezone.utc).isoformat()),
                alert.get("severity", "medium"),
                alert.get("category"),
                alert.get("message"),
                alert.get("source_ip"),
                alert.get("destination_ip"),
                alert.get("username"),
                alert.get("filename"),
                alert.get("protocol"),
                alert.get("rule_name"),
                details_json,
            ))
            return getattr(cursor, "lastrowid", 1) or 1

    def get_unacknowledged_alerts(self, limit: int = 50, severity: Optional[str] = None) -> List[Dict[str, Any]]:
        """Get unacknowledged alerts."""
        with self.connection() as conn:
            if severity:
                cursor = conn.execute("""
                    SELECT * FROM alerts
                    WHERE (acknowledged = 0 OR acknowledged = FALSE) AND severity = ?
                    ORDER BY timestamp DESC
                    LIMIT ?
                """, (severity, limit))
            else:
                cursor = conn.execute("""
                    SELECT * FROM alerts
                    WHERE (acknowledged = 0 OR acknowledged = FALSE)
                    ORDER BY timestamp DESC
                    LIMIT ?
                """, (limit,))
            return [dict(row) for row in cursor.fetchall()]

    def acknowledge_alert(self, alert_id: int, acknowledged_by: str) -> bool:
        """Mark an alert as acknowledged."""
        now = datetime.now(timezone.utc).isoformat()
        with self.connection() as conn:
            cursor = conn.execute("""
                UPDATE alerts
                SET acknowledged = 1, acknowledged_by = ?, acknowledged_at = ?
                WHERE id = ?
            """, (acknowledged_by, now, alert_id))
            return cursor.rowcount > 0

    def get_dashboard_stats(self) -> Dict[str, Any]:
        """Get aggregated statistics for dashboard."""
        with self.connection() as conn:
            cursor = conn.execute("""
                SELECT
                    protocol,
                    COUNT(*) as total_transfers,
                    SUM(CASE WHEN status = 'completed' THEN 1 ELSE 0 END) as completed,
                    SUM(CASE WHEN status = 'failed' THEN 1 ELSE 0 END) as failed,
                    COALESCE(SUM(file_size), 0) as total_bytes
                FROM transfers
                GROUP BY protocol
            """)
            transfers_by_proto = {}
            for row in cursor.fetchall():
                row_dict = dict(row)
                transfers_by_proto[row_dict["protocol"]] = {
                    "total_transfers": row_dict["total_transfers"],
                    "completed": row_dict["completed"],
                    "failed": row_dict["failed"],
                    "total_bytes": row_dict["total_bytes"],
                }

            cursor = conn.execute("""
                SELECT severity, COUNT(*) as count
                FROM alerts
                WHERE (acknowledged = 0 OR acknowledged = FALSE)
                GROUP BY severity
            """)
            alerts_by_sev = {dict(row)["severity"]: dict(row)["count"] for row in cursor.fetchall()}

            cursor = conn.execute("SELECT COUNT(DISTINCT session_id) as active FROM transfers WHERE status = 'in_progress'")
            active_sessions = dict(cursor.fetchone() or {}).get("active", 0)

            return {
                "transfers": transfers_by_proto,
                "alerts": alerts_by_sev,
                "active_sessions": active_sessions,
            }

    def get_security_summary(self, hours: int = 24) -> Dict[str, Any]:
        """Get security summary for the last N hours."""
        with self.connection() as conn:
            cursor = conn.execute("""
                SELECT COUNT(*) as count FROM alerts
                WHERE severity IN ('high', 'critical')
            """)
            high_sev = dict(cursor.fetchone() or {}).get("count", 0)

            cursor = conn.execute("""
                SELECT COUNT(*) as count FROM transfers
                WHERE status = 'failed'
            """)
            failed_transfers = dict(cursor.fetchone() or {}).get("count", 0)

            cursor = conn.execute("""
                SELECT COUNT(*) as count FROM transfers
                WHERE encryption_status = 'invalid'
            """)
            invalid_encryptions = dict(cursor.fetchone() or {}).get("count", 0)

            return {
                "high_severity_alerts": high_sev,
                "failed_transfers": failed_transfers,
                "invalid_encryptions": invalid_encryptions,
            }

    def add_security_event(self, event: Union[Any, Dict[str, Any]]) -> int:
        """Insert a canonical SecurityEvent into security_events table."""
        if hasattr(event, "to_dict"):
            data = event.to_dict()
        else:
            data = dict(event)

        metadata_json = json.dumps(data.get("metadata", {}), default=str)

        with self.connection() as conn:
            cursor = conn.execute("""
                INSERT INTO security_events (
                    event_id, timestamp, event_type, source, action,
                    username, process_name, process_pid, process_path, source_ip, destination_ip,
                    source_port, destination_port, protocol, filename, filepath,
                    file_size, hash_before, hash_after, status, result,
                    severity, risk_score, metadata_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                data.get("event_id", str(uuid.uuid4())),
                data.get("timestamp", datetime.now(timezone.utc).isoformat()),
                data.get("event_type", "unknown"),
                data.get("source", "system"),
                data.get("action", "unknown"),
                data.get("user") or data.get("username"),
                data.get("process") or data.get("process_name"),
                data.get("process_pid"),
                data.get("process_path"),
                data.get("source_ip"),
                data.get("destination_ip"),
                data.get("source_port"),
                data.get("destination_port"),
                data.get("protocol"),
                data.get("file") or data.get("filename"),
                data.get("filepath"),
                data.get("size") or data.get("file_size"),
                data.get("hash_before"),
                data.get("hash_after"),
                data.get("status"),
                data.get("result"),
                data.get("severity", "medium"),
                data.get("risk_score", 0),
                metadata_json,
            ))
            return getattr(cursor, "lastrowid", 1) or 1

    def get_security_events(
        self,
        limit: int = 50,
        event_type: Optional[str] = None,
        source: Optional[str] = None,
        username: Optional[str] = None,
        source_ip: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Query canonical SecurityEvent records."""
        with self.connection() as conn:
            query = "SELECT * FROM security_events"
            params = []
            conditions = []

            if event_type:
                conditions.append("event_type = ?")
                params.append(event_type)
            if source:
                conditions.append("source = ?")
                params.append(source)
            if username:
                conditions.append("username = ?")
                params.append(username)
            if source_ip:
                conditions.append("source_ip = ?")
                params.append(source_ip)

            if conditions:
                query += " WHERE " + " AND ".join(conditions)

            query += " ORDER BY timestamp DESC LIMIT ?"
            params.append(limit)

            cursor = conn.execute(query, params)
            results = []
            for row in cursor.fetchall():
                row_dict = dict(row)
                if row_dict.get("metadata_json"):
                    try:
                        row_dict["metadata"] = json.loads(row_dict["metadata_json"])
                    except Exception:
                        row_dict["metadata"] = {}
                else:
                    row_dict["metadata"] = {}
                results.append(row_dict)
            return results

    def get_security_event_by_id(self, event_id: str) -> Optional[Dict[str, Any]]:
        """Retrieve a single SecurityEvent by its UUID."""
        with self.connection() as conn:
            cursor = conn.execute("SELECT * FROM security_events WHERE event_id = ?", (event_id,))
            row = cursor.fetchone()
            if not row:
                return None
            row_dict = dict(row)
            if row_dict.get("metadata_json"):
                try:
                    row_dict["metadata"] = json.loads(row_dict["metadata_json"])
                except Exception:
                    row_dict["metadata"] = {}
            else:
                row_dict["metadata"] = {}
            return row_dict

    def add_detection(self, detection: Union[Any, Dict[str, Any]]) -> int:
        """Insert a state-evaluated Detection into detections table."""
        if hasattr(detection, "to_dict"):
            data = detection.to_dict()
        else:
            data = dict(detection)

        evidence_json = json.dumps(data.get("evidence", {}), default=str)
        metadata_json = json.dumps(data.get("metadata", {}), default=str)

        with self.connection() as conn:
            cursor = conn.execute("""
                INSERT INTO detections (
                    detection_id, rule_id, rule_name, timestamp, severity,
                    category, risk_score, mitre_tactic, mitre_technique,
                    message, response_action, evidence_json, metadata_json, acknowledged
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                data.get("detection_id", str(uuid.uuid4())),
                data.get("rule_id", "UNKNOWN-RULE"),
                data.get("rule_name", "Unknown Detection Rule"),
                data.get("timestamp", datetime.now(timezone.utc).isoformat()),
                data.get("severity", "medium"),
                data.get("category", "suspicious_activity"),
                data.get("risk_score", 50),
                data.get("mitre_tactic"),
                data.get("mitre_technique"),
                data.get("message", ""),
                data.get("response_action", "ALERT"),
                evidence_json,
                metadata_json,
                1 if data.get("acknowledged") else 0,
            ))
            return getattr(cursor, "lastrowid", 1) or 1

    def get_recent_detections(
        self,
        limit: int = 50,
        severity: Optional[str] = None,
        rule_id: Optional[str] = None,
        unacknowledged_only: bool = False,
    ) -> List[Dict[str, Any]]:
        """Query state-evaluated Detection records."""
        with self.connection() as conn:
            query = "SELECT * FROM detections"
            params = []
            conditions = []

            if severity:
                conditions.append("severity = ?")
                params.append(severity)
            if rule_id:
                conditions.append("rule_id = ?")
                params.append(rule_id)
            if unacknowledged_only:
                conditions.append("(acknowledged = 0 OR acknowledged = FALSE)")

            if conditions:
                query += " WHERE " + " AND ".join(conditions)

            query += " ORDER BY timestamp DESC LIMIT ?"
            params.append(limit)

            cursor = conn.execute(query, params)
            results = []
            for row in cursor.fetchall():
                row_dict = dict(row)
                if row_dict.get("evidence_json"):
                    try:
                        row_dict["evidence"] = json.loads(row_dict["evidence_json"])
                    except Exception:
                        row_dict["evidence"] = {}
                else:
                    row_dict["evidence"] = {}
                results.append(row_dict)
            return results

    def get_mitre_coverage_summary(self) -> Dict[str, Any]:
        """Aggregate detection counts grouped by MITRE technique and tactic."""
        with self.connection() as conn:
            cursor = conn.execute("""
                SELECT
                    mitre_technique,
                    mitre_tactic,
                    COUNT(*) as detection_count
                FROM detections
                WHERE mitre_technique IS NOT NULL
                GROUP BY mitre_technique, mitre_tactic
                ORDER BY detection_count DESC
            """)
            techniques = []
            tactics = {}
            for row in cursor.fetchall():
                row_dict = dict(row)
                tactic_name = row_dict["mitre_tactic"]
                cnt = row_dict["detection_count"]
                techniques.append({
                    "technique": row_dict["mitre_technique"],
                    "tactic": tactic_name,
                    "count": cnt,
                })
                if tactic_name:
                    tactics[tactic_name] = tactics.get(tactic_name, 0) + cnt

            cursor = conn.execute("SELECT COUNT(*) as total FROM detections")
            total = dict(cursor.fetchone() or {}).get("total", 0)

            return {
                "total_detections": total,
                "techniques": techniques,
                "tactics": tactics,
            }

    def add_purple_result(self, result: Union[Any, Dict[str, Any]]) -> int:
        """Insert an adversary emulation test result into purple_exercises table."""
        if hasattr(result, "to_dict"):
            data = result.to_dict()
        else:
            data = dict(result)

        details_json = json.dumps(data.get("details", {}), default=str)

        with self.connection() as conn:
            cursor = conn.execute("""
                INSERT INTO purple_exercises (
                    timestamp, scenario_id, scenario_name, mitre_tactic,
                    mitre_technique, expected_rule_id, expected_detections,
                    observed_detections, detected, alert_severity, mitre_mapped,
                    evidence_complete, result, details_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                data.get("timestamp", datetime.now(timezone.utc).isoformat()),
                data.get("scenario_id", "PURPLE-000"),
                data.get("scenario_name", "Unknown Scenario"),
                data.get("mitre_tactic", "Unknown"),
                data.get("mitre_technique", "Unknown"),
                data.get("expected_rule_id", "SFTM-000"),
                data.get("expected_detections", 1),
                data.get("observed_detections", 0),
                1 if data.get("detected") else 0,
                data.get("alert_severity"),
                1 if data.get("mitre_mapped") else 0,
                1 if data.get("evidence_complete") else 0,
                data.get("result", "FAIL"),
                details_json,
            ))
            return getattr(cursor, "lastrowid", 1) or 1

    def get_purple_history(self, limit: int = 50) -> List[Dict[str, Any]]:
        """Query Purple Team validation history."""
        with self.connection() as conn:
            cursor = conn.execute("""
                SELECT * FROM purple_exercises
                ORDER BY timestamp DESC
                LIMIT ?
            """, (limit,))
            results = []
            for row in cursor.fetchall():
                row_dict = dict(row)
                if row_dict.get("details_json"):
                    try:
                        row_dict["details"] = json.loads(row_dict["details_json"])
                    except Exception:
                        row_dict["details"] = {}
                else:
                    row_dict["details"] = {}
                row_dict["detected"] = bool(row_dict.get("detected", 0))
                row_dict["mitre_mapped"] = bool(row_dict.get("mitre_mapped", 0))
                row_dict["evidence_complete"] = bool(row_dict.get("evidence_complete", 0))
                results.append(row_dict)
            return results

    def get_detection_coverage_metrics(self) -> Dict[str, Any]:
        """Compute real-time detection validation coverage metrics from purple team runs."""
        with self.connection() as conn:
            cursor = conn.execute("""
                SELECT scenario_id, detected, result, mitre_technique, mitre_tactic, timestamp
                FROM purple_exercises
                WHERE id IN (
                    SELECT MAX(id) FROM purple_exercises GROUP BY scenario_id
                )
            """)
            latest_runs = [dict(r) for r in cursor.fetchall()]
            total_scenarios = len(latest_runs)
            detected_scenarios = sum(1 for r in latest_runs if r.get("detected") in [1, True])
            passed_scenarios = sum(1 for r in latest_runs if r.get("result") == "PASS")

            coverage_pct = round((detected_scenarios / total_scenarios) * 100, 1) if total_scenarios > 0 else 0.0

            return {
                "total_scenarios_tested": total_scenarios,
                "detected_scenarios": detected_scenarios,
                "passed_scenarios": passed_scenarios,
                "detection_coverage_percentage": coverage_pct,
                "scenarios": latest_runs,
            }

    def add_incident(self, incident: Union[Any, Dict[str, Any]]) -> int:
        """Record or update a security incident and its chronological timeline."""
        if hasattr(incident, "to_dict"):
            data = incident.to_dict()
        else:
            data = dict(incident)

        evidence_json = json.dumps(data.get("evidence", {}), default=str)
        timeline_json = json.dumps(data.get("timeline", []), default=str)
        rules_json = json.dumps(data.get("detection_rules", []), default=str)
        tactics_json = json.dumps(data.get("mitre_tactics", []), default=str)
        techniques_json = json.dumps(data.get("mitre_techniques", []), default=str)
        metadata_json = json.dumps(data.get("metadata", {}), default=str)

        with self.connection() as conn:
            cursor = conn.execute(
                "SELECT id FROM incidents WHERE incident_id = ?",
                (data.get("incident_id"),)
            )
            existing = cursor.fetchone()

            if existing:
                existing_dict = dict(existing) if hasattr(existing, "keys") else {"id": existing[0]}
                conn.execute("""
                    UPDATE incidents SET
                        title = ?, timestamp_start = ?, timestamp_end = ?, severity = ?,
                        status = ?, risk_score = ?, primary_user = ?, primary_source_ip = ?,
                        primary_destination_ip = ?, detection_rules_json = ?, mitre_tactics_json = ?,
                        mitre_techniques_json = ?, evidence_json = ?, timeline_json = ?,
                        analyst_notes = ?, conclusion = ?, metadata_json = ?
                    WHERE incident_id = ?
                """, (
                    data.get("title", "Correlated Security Incident"),
                    data.get("timestamp_start", datetime.now(timezone.utc).isoformat()),
                    data.get("timestamp_end", datetime.now(timezone.utc).isoformat()),
                    data.get("severity", "high"),
                    data.get("status", "open"),
                    int(data.get("risk_score", 75)),
                    data.get("primary_user"),
                    data.get("primary_source_ip"),
                    data.get("primary_destination_ip"),
                    rules_json,
                    tactics_json,
                    techniques_json,
                    evidence_json,
                    timeline_json,
                    data.get("analyst_notes", ""),
                    data.get("conclusion", ""),
                    metadata_json,
                    data.get("incident_id"),
                ))
                return existing_dict.get("id", 1)
            else:
                cursor = conn.execute("""
                    INSERT INTO incidents (
                        incident_id, title, timestamp_start, timestamp_end, severity,
                        status, risk_score, primary_user, primary_source_ip,
                        primary_destination_ip, detection_rules_json, mitre_tactics_json,
                        mitre_techniques_json, evidence_json, timeline_json,
                        analyst_notes, conclusion, metadata_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    data.get("incident_id", f"INC-{uuid.uuid4().hex[:8].upper()}"),
                    data.get("title", "Correlated Security Incident"),
                    data.get("timestamp_start", datetime.now(timezone.utc).isoformat()),
                    data.get("timestamp_end", datetime.now(timezone.utc).isoformat()),
                    data.get("severity", "high"),
                    data.get("status", "open"),
                    int(data.get("risk_score", 75)),
                    data.get("primary_user"),
                    data.get("primary_source_ip"),
                    data.get("primary_destination_ip"),
                    rules_json,
                    tactics_json,
                    techniques_json,
                    evidence_json,
                    timeline_json,
                    data.get("analyst_notes", ""),
                    data.get("conclusion", ""),
                    metadata_json,
                ))
                return getattr(cursor, "lastrowid", 1) or 1

    def get_incidents(
        self,
        limit: int = 50,
        status: Optional[str] = None,
        severity: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Get security incidents with optional filters."""
        with self.connection() as conn:
            query = "SELECT * FROM incidents"
            params = []
            conditions = []

            if status:
                conditions.append("status = ?")
                params.append(status)
            if severity:
                conditions.append("severity = ?")
                params.append(severity)

            if conditions:
                query += " WHERE " + " AND ".join(conditions)

            query += " ORDER BY timestamp_end DESC LIMIT ?"
            params.append(limit)

            cursor = conn.execute(query, params)
            results = []
            for row in cursor.fetchall():
                row_dict = dict(row)
                for json_col, target_key in [
                    ("timeline_json", "timeline"),
                    ("evidence_json", "evidence"),
                    ("detection_rules_json", "detection_rules"),
                    ("mitre_tactics_json", "mitre_tactics"),
                    ("mitre_techniques_json", "mitre_techniques"),
                    ("metadata_json", "metadata"),
                ]:
                    if row_dict.get(json_col):
                        try:
                            row_dict[target_key] = json.loads(row_dict[json_col])
                        except Exception:
                            row_dict[target_key] = [] if "s" in target_key or target_key == "timeline" else {}
                    else:
                        row_dict[target_key] = [] if "s" in target_key or target_key == "timeline" else {}
                results.append(row_dict)
            return results

    def get_incident_by_id(self, incident_id: str) -> Optional[Dict[str, Any]]:
        """Get a single incident by its unique ID."""
        with self.connection() as conn:
            cursor = conn.execute("SELECT * FROM incidents WHERE incident_id = ?", (incident_id,))
            row = cursor.fetchone()
            if not row:
                return None
            row_dict = dict(row)
            for json_col, target_key in [
                ("timeline_json", "timeline"),
                ("evidence_json", "evidence"),
                ("detection_rules_json", "detection_rules"),
                ("mitre_tactics_json", "mitre_tactics"),
                ("mitre_techniques_json", "mitre_techniques"),
                ("metadata_json", "metadata"),
            ]:
                if row_dict.get(json_col):
                    try:
                        row_dict[target_key] = json.loads(row_dict[json_col])
                    except Exception:
                        row_dict[target_key] = [] if "s" in target_key or target_key == "timeline" else {}
                else:
                    row_dict[target_key] = [] if "s" in target_key or target_key == "timeline" else {}
            return row_dict

    def update_incident_status(
        self,
        incident_id: str,
        status: str,
        analyst_notes: Optional[str] = None,
        conclusion: Optional[str] = None,
    ) -> bool:
        """Update incident investigation status and analyst notes."""
        with self.connection() as conn:
            query = "UPDATE incidents SET status = ?"
            params = [status]
            if analyst_notes is not None:
                query += ", analyst_notes = ?"
                params.append(analyst_notes)
            if conclusion is not None:
                query += ", conclusion = ?"
                params.append(conclusion)
            query += " WHERE incident_id = ?"
            params.append(incident_id)

            cursor = conn.execute(query, params)
            return cursor.rowcount > 0

    def get_incident_timeline(self, incident_id: str) -> List[Dict[str, Any]]:
        """Get chronological event timeline for an incident."""
        inc = self.get_incident_by_id(incident_id)
        if not inc:
            return []
        return inc.get("timeline", [])
