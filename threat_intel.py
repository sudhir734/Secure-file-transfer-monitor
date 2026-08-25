"""
Threat Intelligence module for Secure File Transfer Monitoring System.
Provides reputation checks for file extensions and process names.
"""

from typing import List, Dict, Any, Optional
from pathlib import Path


class ThreatIntel:
    """Simulated threat intelligence service."""

    SUSPICIOUS_EXTENSIONS = [
        ".exe", ".bat", ".ps1", ".vbs", ".scr", ".sh", ".php", ".py", ".jsp"
    ]
    
    MALICIOUS_FILENAMES = [
        "mimikatz", "psexec", "nc.exe", "ncat", "reverse_shell", "payload"
    ]
    
    SUSPICIOUS_PROCESSES = [
        "powershell.exe", "cmd.exe", "wscript.exe", "cscript.exe", "certutil.exe",
        "bitsadmin.exe", "regsvr32.exe", "mshta.exe"
    ]

    @classmethod
    def is_suspicious_file(cls, filename: str) -> bool:
        """Check if a filename or extension is suspicious."""
        filename = filename.lower()
        
        # Check extensions
        if any(filename.endswith(ext) for ext in cls.SUSPICIOUS_EXTENSIONS):
            return True
            
        # Check malicious patterns
        if any(pattern in filename for pattern in cls.MALICIOUS_FILENAMES):
            return True
            
        return False

    @classmethod
    def is_suspicious_process(cls, process_name: str) -> bool:
        """Check if a process name is historically used in attacks."""
        if not process_name or process_name == "unknown":
            return False
            
        process_name = process_name.lower()
        return any(proc in process_name for proc in cls.SUSPICIOUS_PROCESSES)

    @classmethod
    def get_risk_score(cls, event_data: Dict[str, Any]) -> int:
        """Calculate a simple risk score (0-100) based on multiple factors."""
        score = 0
        
        filename = event_data.get("filename", "")
        if cls.is_suspicious_file(filename):
            score += 30
            
        process_name = event_data.get("process_name", "")
        if cls.is_suspicious_process(process_name):
            score += 40
            
        severity = event_data.get("severity", "low")
        if severity == "high":
            score += 20
        elif severity == "critical":
            score += 30
            
        return min(score, 100)
