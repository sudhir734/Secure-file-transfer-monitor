"""
Persistent State Store and Crash Recovery Engine for SFTM.
Periodically checkpoints in-flight sliding windows and incident correlation buffers
to persistent storage so attack tracking survives process restarts.
"""

from datetime import datetime, timezone
import json
import logging
import threading
import time
from typing import Dict, Any, List, Optional

from database import Database


class StateStore:
    """
    Manages persistent state snapshots for DetectionEngine and IncidentCorrelator.
    """

    def __init__(self, db: Database, checkpoint_interval_seconds: int = 60):
        self.db = db
        self.checkpoint_interval_seconds = checkpoint_interval_seconds
        self._lock = threading.RLock()
        self._init_schema()

    def _init_schema(self) -> None:
        """Create checkpoints table in database."""
        try:
            with self.db.connection() as conn:
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS engine_state_checkpoints (
                        component_name TEXT PRIMARY KEY,
                        state_json TEXT NOT NULL,
                        updated_at TEXT NOT NULL
                    )
                """)
        except Exception as e:
            logging.error(f"Failed to initialize engine_state_checkpoints table: {e}")

    def save_checkpoint(self, component_name: str, state_data: Dict[str, Any]) -> bool:
        """Save a component state snapshot to persistent storage."""
        with self._lock:
            try:
                state_json = json.dumps(state_data, default=str)
                now = datetime.now(timezone.utc).isoformat()
                with self.db.connection() as conn:
                    # Upsert
                    cursor = conn.execute(
                        "SELECT component_name FROM engine_state_checkpoints WHERE component_name = ?",
                        (component_name,)
                    )
                    if cursor.fetchone():
                        conn.execute(
                            "UPDATE engine_state_checkpoints SET state_json = ?, updated_at = ? WHERE component_name = ?",
                            (state_json, now, component_name)
                        )
                    else:
                        conn.execute(
                            "INSERT INTO engine_state_checkpoints (component_name, state_json, updated_at) VALUES (?, ?, ?)",
                            (component_name, state_json, now)
                        )
                return True
            except Exception as e:
                logging.error(f"Failed to save checkpoint for {component_name}: {e}")
                return False

    def load_checkpoint(self, component_name: str, max_age_seconds: int = 3600) -> Optional[Dict[str, Any]]:
        """Load the latest checkpoint for a component if not expired."""
        with self._lock:
            try:
                with self.db.connection() as conn:
                    cursor = conn.execute(
                        "SELECT state_json, updated_at FROM engine_state_checkpoints WHERE component_name = ?",
                        (component_name,)
                    )
                    row = cursor.fetchone()
                    if not row:
                        return None
                    
                    row_dict = dict(row)
                    updated_at_str = row_dict.get("updated_at")
                    if updated_at_str:
                        dt = datetime.fromisoformat(updated_at_str.replace("Z", "+00:00"))
                        age = time.time() - dt.timestamp()
                        if age > max_age_seconds:
                            logging.info(f"Checkpoint for {component_name} expired ({int(age)}s old).")
                            return None

                    return json.loads(row_dict["state_json"])
            except Exception as e:
                logging.error(f"Failed to load checkpoint for {component_name}: {e}")
                return None
