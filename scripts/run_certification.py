#!/usr/bin/env python3
"""
SFTM Automated Certification Runner Script (Phase 30).
Runs CERT-001 end-to-end security certification and writes report.
"""

import sys
import os

# Add parent directory to path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from config import Config
from database import Database
from core.certification_runner import CertificationRunner


def main():
    config = Config.from_env()
    config.ensure_dirs()
    db = Database(config.database.path)
    runner = CertificationRunner(config, db)
    
    report_file = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "docs", "CERTIFICATION_REPORT.md")
    result = runner.run_certification(report_path=report_file, verbose=True)
    
    print(f"\n[+] Certification Status: {result.status}")
    print(f"[+] Report generated: {report_file}")
    
    sys.exit(0 if result.status == "PASS" else 1)


if __name__ == "__main__":
    main()
