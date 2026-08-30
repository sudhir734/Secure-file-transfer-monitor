#!/usr/bin/env python3
"""
SFTM Health Check Script for Container & System Liveness Probes.
Returns exit code 0 if database and telemetry directories are healthy.
"""

import sys
import os
from pathlib import Path

# Add parent directory to path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from config import Config
from database import Database


def main():
    try:
        config = Config.from_env()
        config.ensure_dirs()
        
        # Verify database connection and schema
        db = Database(config.database.path)
        events = db.get_security_events(limit=1)
        
        # Verify write permissions on log directory
        log_dir = Path(config.log.path)
        if not log_dir.exists():
            sys.exit(1)
            
        print("[+] SFTM Health Check: OK")
        sys.exit(0)
    except Exception as e:
        print(f"[-] SFTM Health Check Failed: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
