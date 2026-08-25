"""
Database module for Secure File Transfer Monitoring System.
SQLite-based storage for transfer records, alerts, and audit logs.
"""

import json
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional, List, Dict, Any, Union
from contextlib import contextmanager

from config import Config


class Database:
    """SQLite database manager for transfer monitoring data."""

    SCHEMA_VERSION = 1

    def __init__(self, db_path: str):
        self.db_path = db_path
        self._init_db()

    @contextmanager
    def connection(self):
        """Context manager for database connections."""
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

    def _init_db(self) -> None:
        """Initialize database schema."""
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

                -- Security alerts table
                CREATE TABLE IF NOT EXISTS alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    category TEXT NOT NULL,
                    message TEXT NOT NULL,
                    source_ip TEXT,
                    username TEXT,
                    filename TEXT,
                    protocol TEXT,
                    process_name TEXT,
                    acknowledged INTEGER DEFAULT 0,
                    acknowledged_by TEXT,
                    acknowledged_at TEXT,
                    created_at TEXT DEFAULT CURRENT_TIMESTAMP
                );

                -- Access audit log table
                CREATE TABLE IF NOT EXISTS access_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    username TEXT NOT NULL,
                    source_ip TEXT,
                    protocol TEXT,
                    action TEXT NOT NULL,
                    resource TEXT,
                    result TEXT,
                    session_id TEXT,
                    created_at TEXT DEFAULT CURRENT_TIMESTAMP
                );

                -- Encryption audit table
                CREATE TABLE IF NOT EXISTS encryption_audits (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    protocol TEXT NOT NULL,
                    connection_id TEXT,
                    cipher_suite TEXT,
                    key_length INTEGER,
                    protocol_version TEXT,
                    certificate_subject TEXT,
                    certificate_issuer TEXT,
                    certificate_expiry TEXT,
                    is_valid INTEGER,
                    validation_error TEXT,
                    created_at TEXT DEFAULT CURRENT_TIMESTAMP
                );

                -- Security events table (SFTM v0.2 canonical event storage)
                CREATE TABLE IF NOT EXISTS security_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT UNIQUE NOT NULL,
                    timestamp TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    source TEXT NOT NULL,
                    action TEXT NOT NULL,
                    username TEXT,
                    source_ip TEXT,
                    destination_ip TEXT,
                    protocol TEXT,
                    session_id TEXT,
                    filename TEXT,
                    filepath TEXT,
                    file_size INTEGER,
                    direction TEXT,
                    status TEXT,
                    result TEXT,
                    process_name TEXT,
                    process_pid INTEGER,
                    hash_before TEXT,
                    hash_after TEXT,
                    resource TEXT,
                    severity TEXT,
                    metadata_json TEXT,
                    created_at TEXT DEFAULT CURRENT_TIMESTAMP
                );

                -- Detections table (Phase 2 Detection Engineering)
                CREATE TABLE IF NOT EXISTS detections (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    detection_id TEXT UNIQUE NOT NULL,
                    timestamp TEXT NOT NULL,
                    rule_id TEXT NOT NULL,
                    rule_name TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    category TEXT NOT NULL,
                    message TEXT NOT NULL,
                    mitre_tactic TEXT,
                    mitre_technique TEXT,
                    risk_score INTEGER DEFAULT 50,
                    evidence_json TEXT,
                    response_action TEXT DEFAULT 'ALERT',
                    acknowledged INTEGER DEFAULT 0,
                    acknowledged_by TEXT,
                    acknowledged_at TEXT,
                    metadata_json TEXT,
                    created_at TEXT DEFAULT CURRENT_TIMESTAMP
                );

                -- Migration: Add process_name column if missing (for existing databases)
            """)
            
            # Simple migration for SQLite
            try:
                conn.execute("ALTER TABLE transfers ADD COLUMN process_name TEXT")
            except sqlite3.OperationalError:
                pass # Already exists
                
            try:
                conn.execute("ALTER TABLE alerts ADD COLUMN process_name TEXT")
            except sqlite3.OperationalError:
                pass # Already exists

            conn.executescript("""
                -- Dashboard statistics view
                CREATE VIEW IF NOT EXISTS transfer_stats AS
                SELECT
                    protocol,
                    COUNT(*) as total_transfers,
                    SUM(CASE WHEN status = 'completed' THEN 1 ELSE 0 END) as completed,
                    SUM(CASE WHEN status = 'failed' THEN 1 ELSE 0 END) as failed,
                    SUM(CASE WHEN status = 'in_progress' THEN 1 ELSE 0 END) as in_progress,
                    SUM(file_size) as total_bytes,
                    AVG(file_size) as avg_file_size
                FROM transfers
                WHERE timestamp >= datetime('now', '-24 hours')
                GROUP BY protocol;

                -- Indexes for performance
                CREATE INDEX IF NOT EXISTS idx_transfers_timestamp ON transfers(timestamp);
                CREATE INDEX IF NOT EXISTS idx_transfers_protocol ON transfers(protocol);
                CREATE INDEX IF NOT EXISTS idx_transfers_username ON transfers(username);
                CREATE INDEX IF NOT EXISTS idx_alerts_timestamp ON alerts(timestamp);
                CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);
                CREATE INDEX IF NOT EXISTS idx_access_logs_timestamp ON access_logs(timestamp);

                -- Canonical security events indexes
                CREATE INDEX IF NOT EXISTS idx_security_events_timestamp ON security_events(timestamp);
                CREATE INDEX IF NOT EXISTS idx_security_events_event_type ON security_events(event_type);
                CREATE INDEX IF NOT EXISTS idx_security_events_source ON security_events(source);
                CREATE INDEX IF NOT EXISTS idx_security_events_username ON security_events(username);
                CREATE INDEX IF NOT EXISTS idx_security_events_source_ip ON security_events(source_ip);
                CREATE INDEX IF NOT EXISTS idx_security_events_session_id ON security_events(session_id);
                CREATE INDEX IF NOT EXISTS idx_security_events_event_id ON security_events(event_id);

                -- Detections indexes
                CREATE INDEX IF NOT EXISTS idx_detections_timestamp ON detections(timestamp);
                CREATE INDEX IF NOT EXISTS idx_detections_rule_id ON detections(rule_id);
                CREATE INDEX IF NOT EXISTS idx_detections_severity ON detections(severity);
                CREATE INDEX IF NOT EXISTS idx_detections_mitre_technique ON detections(mitre_technique);
                CREATE INDEX IF NOT EXISTS idx_detections_mitre_tactic ON detections(mitre_tactic);

                -- Purple Team exercise validation table
                CREATE TABLE IF NOT EXISTS purple_exercises (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    exercise_id TEXT NOT NULL,
                    scenario_id TEXT NOT NULL,
                    scenario_name TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    mitre_technique TEXT NOT NULL,
                    mitre_tactic TEXT NOT NULL,
                    expected_rule TEXT NOT NULL,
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

                -- Security incidents table (Phase 3/7 Behavioral Correlation & Incident Timeline)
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
                transfer.get("status", "completed"),
                transfer.get("encryption_status"),
                transfer.get("hash_before"),
                transfer.get("hash_after"),
                transfer.get("process_name"),
                transfer.get("session_id"),
            ))
            return cursor.lastrowid

    def add_alert(self, alert: Dict[str, Any]) -> int:
        """Record a security alert."""
        with self.connection() as conn:
            cursor = conn.execute("""
                INSERT INTO alerts (
                    timestamp, severity, category, message, source_ip, 
                    username, filename, protocol, process_name
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                alert.get("timestamp", datetime.now(timezone.utc).isoformat()),
                alert.get("severity", "medium"),
                alert.get("category", "general"),
                alert.get("message"),
                alert.get("source_ip"),
                alert.get("username"),
                alert.get("filename"),
                alert.get("protocol"),
                alert.get("process_name"),
            ))
            return cursor.lastrowid

    def acknowledge_alert(self, alert_id: int, acknowledged_by: str) -> None:
        """Mark an alert as acknowledged."""
        with self.connection() as conn:
            conn.execute("""
                UPDATE alerts
                SET acknowledged = 1, acknowledged_by = ?, acknowledged_at = ?
                WHERE id = ?
            """, (acknowledged_by, datetime.now(timezone.utc).isoformat(), alert_id))

    def add_access_log(self, log: Dict[str, Any]) -> int:
        """Record an access audit log entry."""
        with self.connection() as conn:
            cursor = conn.execute("""
                INSERT INTO access_logs (
                    timestamp, event_type, username, source_ip, protocol,
                    action, resource, result, session_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                log.get("timestamp", datetime.now(timezone.utc).isoformat()),
                log.get("event_type"),
                log.get("username"),
                log.get("source_ip"),
                log.get("protocol"),
                log.get("action"),
                log.get("resource"),
                log.get("result"),
                log.get("session_id"),
            ))
            return cursor.lastrowid

    def add_encryption_audit(self, audit: Dict[str, Any]) -> int:
        """Record an encryption audit entry."""
        with self.connection() as conn:
            cursor = conn.execute("""
                INSERT INTO encryption_audits (
                    timestamp, protocol, connection_id, cipher_suite, key_length,
                    protocol_version, certificate_subject, certificate_issuer,
                    certificate_expiry, is_valid, validation_error
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                audit.get("timestamp", datetime.now(timezone.utc).isoformat()),
                audit.get("protocol"),
                audit.get("connection_id"),
                audit.get("cipher_suite"),
                audit.get("key_length"),
                audit.get("protocol_version"),
                audit.get("certificate_subject"),
                audit.get("certificate_issuer"),
                audit.get("certificate_expiry"),
                1 if audit.get("is_valid", True) else 0,
                audit.get("validation_error"),
            ))
            return cursor.lastrowid

    def get_recent_transfers(self, limit: int = 50) -> List[Dict]:
        """Get recent file transfers."""
        with self.connection() as conn:
            cursor = conn.execute("""
                SELECT * FROM transfers ORDER BY timestamp DESC LIMIT ?
            """, (limit,))
            return [dict(row) for row in cursor.fetchall()]

    def get_unacknowledged_alerts(self, severity: Optional[str] = None, limit: Optional[int] = None) -> List[Dict]:
        """Get unacknowledged alerts, optionally filtered by severity."""
        with self.connection() as conn:
            query = "SELECT * FROM alerts WHERE acknowledged = 0"
            params: List[Any] = []
            
            if severity:
                query += " AND severity = ?"
                params.append(severity)
                
            query += " ORDER BY timestamp DESC"
            
            if limit:
                query += " LIMIT ?"
                params.append(limit)
            
            cursor = conn.execute(query, params)
            return [dict(row) for row in cursor.fetchall()]

    def get_dashboard_stats(self) -> Dict[str, Any]:
        """Get statistics for the dashboard."""
        with self.connection() as conn:
            # Transfer stats by protocol
            stats_cursor = conn.execute("SELECT * FROM transfer_stats")
            transfer_stats = {row["protocol"]: dict(row) for row in stats_cursor.fetchall()}

            # Recent alerts count
            alerts_cursor = conn.execute("""
                SELECT severity, COUNT(*) as count
                FROM alerts
                WHERE timestamp >= datetime('now', '-1 hour')
                GROUP BY severity
            """)
            alert_stats = {row["severity"]: row["count"] for row in alerts_cursor.fetchall()}

            # Active sessions
            session_cursor = conn.execute("""
                SELECT COUNT(DISTINCT session_id) as active_sessions
                FROM transfers
                WHERE status = 'in_progress'
            """)
            active_sessions = session_cursor.fetchone()["active_sessions"]

            return {
                "transfers": transfer_stats,
                "alerts": alert_stats,
                "active_sessions": active_sessions,
            }

    def get_transfers_by_user(self, username: str, limit: int = 20) -> List[Dict]:
        """Get transfers for a specific user."""
        with self.connection() as conn:
            cursor = conn.execute("""
                SELECT * FROM transfers
                WHERE username = ?
                ORDER BY timestamp DESC
                LIMIT ?
            """, (username, limit))
            return [dict(row) for row in cursor.fetchall()]

    def get_security_summary(self, hours: int = 24) -> Dict[str, Any]:
        """Get security summary for the dashboard."""
        with self.connection() as conn:
            hours_ago = f"-{hours} hours"

            # Failed transfers
            failed = conn.execute("""
                SELECT COUNT(*) FROM transfers
                WHERE status = 'failed' AND timestamp >= datetime('now', ?)
            """, (hours_ago,)).fetchone()[0]

            # High severity alerts
            high_alerts = conn.execute("""
                SELECT COUNT(*) FROM alerts
                WHERE severity IN ('high', 'critical') AND timestamp >= datetime('now', ?)
            """, (hours_ago,)).fetchone()[0]

            # Invalid encryptions
            invalid_encryption = conn.execute("""
                SELECT COUNT(*) FROM encryption_audits
                WHERE is_valid = 0 AND timestamp >= datetime('now', ?)
            """, (hours_ago,)).fetchone()[0]

            return {
                "failed_transfers": failed,
                "high_severity_alerts": high_alerts,
                "invalid_encryptions": invalid_encryption,
            }

    def add_security_event(self, event: Union[Any, Dict[str, Any]]) -> int:
        """
        Record a normalized SecurityEvent in the database.
        
        Accepts a SecurityEvent instance or a dictionary.
        """
        if hasattr(event, "to_dict"):
            event_data = event.to_dict()
        else:
            event_data = dict(event)

        metadata = event_data.get("metadata", {})
        metadata_json = json.dumps(metadata, default=str) if metadata else "{}"

        with self.connection() as conn:
            cursor = conn.execute("""
                INSERT INTO security_events (
                    event_id, timestamp, event_type, source, action,
                    username, source_ip, destination_ip, protocol, session_id,
                    filename, filepath, file_size, direction, status,
                    result, process_name, process_pid, hash_before, hash_after,
                    resource, severity, metadata_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                event_data.get("event_id"),
                event_data.get("timestamp", datetime.now(timezone.utc).isoformat()),
                event_data.get("event_type"),
                event_data.get("source"),
                event_data.get("action"),
                event_data.get("username"),
                event_data.get("source_ip"),
                event_data.get("destination_ip"),
                event_data.get("protocol"),
                event_data.get("session_id"),
                event_data.get("filename"),
                event_data.get("filepath"),
                event_data.get("file_size"),
                event_data.get("direction"),
                event_data.get("status"),
                event_data.get("result"),
                event_data.get("process_name"),
                event_data.get("process_pid"),
                event_data.get("hash_before"),
                event_data.get("hash_after"),
                event_data.get("resource"),
                event_data.get("severity"),
                metadata_json,
            ))
            return cursor.lastrowid

    def get_security_events(
        self,
        limit: int = 50,
        event_type: Optional[str] = None,
        source: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Get recent normalized security events with optional filtering."""
        with self.connection() as conn:
            query = "SELECT * FROM security_events"
            params: List[Any] = []
            conditions: List[str] = []

            if event_type:
                conditions.append("event_type = ?")
                params.append(event_type)

            if source:
                conditions.append("source = ?")
                params.append(source)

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
        """Get a single security event by its unique event_id."""
        with self.connection() as conn:
            cursor = conn.execute("""
                SELECT * FROM security_events WHERE event_id = ?
            """, (event_id,))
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
        """
        Record a Detection and its forensic evidence in the database.
        Also synchronizes with the legacy alerts table for backward compatibility.
        """
        if hasattr(detection, "to_dict"):
            data = detection.to_dict()
        else:
            data = dict(detection)

        evidence = data.get("evidence", {})
        evidence_json = json.dumps(evidence if isinstance(evidence, dict) else {}, default=str)
        metadata = data.get("metadata", {})
        metadata_json = json.dumps(metadata if isinstance(metadata, dict) else {}, default=str)

        # Primary insert into detections table
        with self.connection() as conn:
            cursor = conn.execute("""
                INSERT INTO detections (
                    detection_id, timestamp, rule_id, rule_name, severity,
                    category, message, mitre_tactic, mitre_technique, risk_score,
                    evidence_json, response_action, acknowledged, acknowledged_by,
                    acknowledged_at, metadata_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                data.get("detection_id"),
                data.get("timestamp", datetime.now(timezone.utc).isoformat()),
                data.get("rule_id", "SFTM-GEN-001"),
                data.get("rule_name", "Generic Detection"),
                data.get("severity", "medium"),
                data.get("category", "security_violation"),
                data.get("message", ""),
                data.get("mitre_tactic"),
                data.get("mitre_technique"),
                int(data.get("risk_score", 50)),
                evidence_json,
                data.get("response_action", "ALERT"),
                1 if data.get("acknowledged") else 0,
                data.get("acknowledged_by"),
                data.get("acknowledged_at"),
                metadata_json,
            ))
            detection_row_id = cursor.lastrowid

        # Backward compatibility: synchronize to alerts table
        try:
            ev_dict = evidence if isinstance(evidence, dict) else {}
            source_ips = ev_dict.get("source_ips", [])
            usernames = ev_dict.get("usernames", [])
            filenames = ev_dict.get("filenames", [])
            processes = ev_dict.get("processes", [])

            self.add_alert({
                "timestamp": data.get("timestamp", datetime.now(timezone.utc).isoformat()),
                "severity": data.get("severity", "medium"),
                "category": data.get("category", "security_violation"),
                "message": f"[{data.get('rule_id')}] {data.get('message')}",
                "source_ip": source_ips[0] if source_ips else None,
                "username": usernames[0] if usernames else None,
                "filename": filenames[0] if filenames else None,
                "protocol": data.get("metadata", {}).get("protocol", "LOCAL_FS"),
                "process_name": processes[0] if processes else None,
            })
        except Exception:
            pass

        return detection_row_id

    def get_recent_detections(
        self,
        limit: int = 50,
        severity: Optional[str] = None,
        rule_id: Optional[str] = None,
        unacknowledged_only: bool = False,
    ) -> List[Dict[str, Any]]:
        """Get recent detections with optional severity and rule filters."""
        with self.connection() as conn:
            query = "SELECT * FROM detections"
            params: List[Any] = []
            conditions: List[str] = []

            if unacknowledged_only:
                conditions.append("acknowledged = 0")
            if severity:
                conditions.append("severity = ?")
                params.append(severity)
            if rule_id:
                conditions.append("rule_id = ?")
                params.append(rule_id)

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

                if row_dict.get("metadata_json"):
                    try:
                        row_dict["metadata"] = json.loads(row_dict["metadata_json"])
                    except Exception:
                        row_dict["metadata"] = {}
                else:
                    row_dict["metadata"] = {}

                row_dict["acknowledged"] = bool(row_dict.get("acknowledged", 0))
                results.append(row_dict)
            return results

    def get_mitre_coverage_summary(self) -> Dict[str, Any]:
        """Aggregate MITRE ATT&CK coverage statistics from all recorded detections."""
        with self.connection() as conn:
            tactic_cursor = conn.execute("""
                SELECT mitre_tactic, COUNT(*) as count
                FROM detections
                WHERE mitre_tactic IS NOT NULL
                GROUP BY mitre_tactic
                ORDER BY count DESC
            """)
            tactics = {row["mitre_tactic"]: row["count"] for row in tactic_cursor.fetchall()}

            technique_cursor = conn.execute("""
                SELECT mitre_technique, mitre_tactic, COUNT(*) as count
                FROM detections
                WHERE mitre_technique IS NOT NULL
                GROUP BY mitre_technique, mitre_tactic
                ORDER BY count DESC
            """)
            techniques = [
                {
                    "technique": row["mitre_technique"],
                    "tactic": row["mitre_tactic"],
                    "count": row["count"],
                }
                for row in technique_cursor.fetchall()
            ]

            total_detections = conn.execute("SELECT COUNT(*) FROM detections").fetchone()[0]

            return {
                "total_detections": total_detections,
                "tactics": tactics,
                "techniques": techniques,
            }

    def acknowledge_detection(self, detection_id: str, acknowledged_by: str) -> bool:
        """Mark a detection as acknowledged."""
        with self.connection() as conn:
            cursor = conn.execute("""
                UPDATE detections
                SET acknowledged = 1, acknowledged_by = ?, acknowledged_at = ?
                WHERE detection_id = ?
            """, (acknowledged_by, datetime.now(timezone.utc).isoformat(), detection_id))
            return cursor.rowcount > 0

    def add_purple_result(self, result: Union[Any, Dict[str, Any]]) -> int:
        """Record a Purple Team adversary emulation result in the database."""
        if hasattr(result, "to_dict"):
            data = result.to_dict()
        else:
            data = dict(result)

        details_json = json.dumps(data.get("details", {}), default=str)

        with self.connection() as conn:
            cursor = conn.execute("""
                INSERT INTO purple_exercises (
                    exercise_id, scenario_id, scenario_name, timestamp,
                    mitre_technique, mitre_tactic, expected_rule, expected_detections,
                    observed_detections, detected, alert_severity, mitre_mapped,
                    evidence_complete, result, details_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                data.get("exercise_id"),
                data.get("scenario_id", "PURPLE-001"),
                data.get("scenario_name", "Emulation Scenario"),
                data.get("timestamp", datetime.now(timezone.utc).isoformat()),
                data.get("mitre_technique", "T0000"),
                data.get("mitre_tactic", "Generic"),
                data.get("expected_rule", "SFTM-GEN-001"),
                int(data.get("expected_detections", 1)),
                int(data.get("observed_detections", 0)),
                1 if data.get("detected") else 0,
                data.get("alert_severity"),
                1 if data.get("mitre_mapped") else 0,
                1 if data.get("evidence_complete") else 0,
                data.get("result", "FAIL"),
                details_json,
            ))
            return cursor.lastrowid

    def get_purple_history(self, limit: int = 50) -> List[Dict[str, Any]]:
        """Get history of Purple Team validation runs."""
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
            # Query the latest exercise run per scenario_id
            cursor = conn.execute("""
                SELECT scenario_id, detected, result, mitre_technique, mitre_tactic, timestamp
                FROM purple_exercises
                WHERE id IN (
                    SELECT MAX(id) FROM purple_exercises GROUP BY scenario_id
                )
            """)
            latest_runs = cursor.fetchall()
            total_scenarios = len(latest_runs)
            detected_scenarios = sum(1 for r in latest_runs if r["detected"] == 1)
            passed_scenarios = sum(1 for r in latest_runs if r["result"] == "PASS")

            coverage_pct = round((detected_scenarios / total_scenarios) * 100, 1) if total_scenarios > 0 else 0.0

            return {
                "total_scenarios_tested": total_scenarios,
                "detected_scenarios": detected_scenarios,
                "passed_scenarios": passed_scenarios,
                "detection_coverage_percentage": coverage_pct,
                "scenarios": [dict(r) for r in latest_runs],
            }

    def add_incident(self, incident: Union[Any, Dict[str, Any]]) -> int:
        """
        Record or update a security incident and its chronological timeline in the database.
        """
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
            # Check if incident already exists to update
            cursor = conn.execute(
                "SELECT id FROM incidents WHERE incident_id = ?",
                (data.get("incident_id"),)
            )
            existing = cursor.fetchone()

            if existing:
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
                return existing[0]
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
                return cursor.lastrowid

    def get_incidents(
        self,
        limit: int = 50,
        status: Optional[str] = None,
        severity: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Get security incidents with optional filters."""
        with self.connection() as conn:
            query = "SELECT * FROM incidents"
            params: List[Any] = []
            conditions: List[str] = []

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




