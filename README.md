# Secure File Transfer Monitor (SFTM)

A comprehensive monitoring system for secure file transfers across multiple protocols (SFTP, FTP/FTPS, HTTPS/TLS) with real-time security auditing, access logging, and file integrity verification.

## Project Overview
This project focuses on developing a Secure File Transfer Monitoring System designed to ensure data confidentiality and track file movement across a system or network.

File transfers—both internal and external—pose significant risks including data leakage, unauthorized access, malware distribution, and insider misuse.

This monitoring system provides:
• File integrity verification

## Key Objectives
• **Local File System Audit**: Real-time monitoring for local file creation, modification, deletion, and movement with process/user tracking.
• **Unified Event Architecture**: Canonical `SecurityEvent` normalization and decoupled `EventBus` routing.
• **Multi-Protocol Simulation**: Stubs and normalization interfaces for SFTP, FTP, and HTTPS transfers.
• **Threat Intelligence**: Built-in rules to detect hacking tools, suspicious scripts, and exfiltration patterns.
• **Integrity Verification**: Automatic SHA-256 hashing to detect file tampering.
• **Compliance Reporting**: Generation of security audit reports for forensic analysis.

> [!NOTE]
> **Protocol Monitoring Status**: Local file system monitoring is fully active via real OS hooks. SFTP, FTP, and HTTPS listener modules currently operate in simulation/demo mode for development and testing.

## Core Features
1. **🛡️ File System Monitoring**: Real-time detection with user/process tracking and canonical `SecurityEvent` emission.
2. **🔄 Unified Event Pipeline**: Centralized `EventBus` and `EventNormalizer` standardizing telemetry across all sensors.
3. **🚨 Advanced Alerting Engine**: Rules-based detection for restricted paths, rapid transfers, and threat intel matches.
4. **📊 Professional Reporting**: Automated markdown report generation with risk scoring and protocol stats.

## System Architecture

```mermaid
graph TD
    FS[File System Monitor] -->|Raw Event| EN[Event Normalizer]
    SFTP[SFTP Listener (Sim)] -.->|Raw Event| EN
    FTP[FTP Listener (Sim)] -.->|Raw Event| EN
    HTTPS[HTTPS Listener (Sim)] -.->|Raw Event| EN
    Access[Access Logger] -->|Raw Event| EN
    Integrity[Integrity Checker] -->|Raw Event| EN
    Encryption[Encryption Auditor] -->|Raw Event| EN
    
    EN -->|Canonical SecurityEvent| Bus[In-Process EventBus]
    
    Bus -->|Pub/Sub| AE[Alert Engine]
    Bus -->|Direct DB Store| DB[(SQLite DB: security_events)]
    
    AE --> DB_Alerts[(SQLite DB: alerts)]
    AE --> Logger[Structured Logger]
    AE --> Notify[Notifications]
    
    DB --> Dashboard[CLI Dashboard]
    DB --> RG[Report Generator]
    RG --> Audit[Audit Reports]
```

## Practical Motivation
Organizations face constant threats involving unauthorized file uploads/downloads, data theft, and malicious file tampering.

Examples include:
• Employees copying sensitive data outside the organization
• Malware modifying or replacing files
• Unauthorized transfers via USB, network shares, or cloud sync tools

A monitoring system helps detect:
• Suspicious file transfers
• Unauthorized data movement
• Integrity violations
• Potential exfiltration attempts


## Features

- **Multi-Protocol Support**: Monitor SFTP, FTP/FTPS, and HTTPS file transfers
- **Encryption Auditing**: Verify TLS/SSL certificate validity and cipher strength
- **Access Control Logging**: Track user identities, source IPs, and permissions
- **File Integrity Checks**: SHA-256 hash verification for transferred files
- **Real-Time Alerts**: Anomaly detection with configurable severity levels
- **CLI Dashboard**: Real-time terminal monitoring using Rich library
- **Structured Logging**: JSON format logs with rotation

## Installation

```bash
cd secure-file-transfer-monitor
pip install -r requirements.txt
```

## Configuration

Copy the example environment file and customize:

```bash
cp .env.example .env
```

### Configuration Options

| Setting | Description | Default |
|---------|-------------|---------|
| `DB_PATH` | SQLite database path | `./data/monitor.db` |
| `LOG_LEVEL` | Logging level | `INFO` |
| `LOG_PATH` | Log directory | `./logs` |
| `SFTP_HOST` | SFTP server host | `localhost` |
| `SFTP_PORT` | SFTP server port | `22` |
| `FTP_HOST` | FTP server host | `localhost` |
| `FTP_PORT` | FTP server port | `21` |
| `HTTPS_MONITOR_ENABLED` | Enable HTTPS monitoring | `true` |
| `HTTPS_PORTS` | HTTPS ports to monitor | `443,8443` |
| `ALERT_THRESHOLD` | Alert severity threshold | `medium` |

## Usage

### Start Monitoring

```bash
python main.py start
```

### Run Dashboard

```bash
python main.py dashboard
```

### View Status

```bash
python main.py status
```

### View Alerts

```bash
python main.py alerts
```

### Run Encryption Audit

```bash
python main.py audit
```

### Verify File Integrity

```bash
python main.py integrity /path/to/file <expected_sha256_hash>
```

## Architecture

```
secure-file-transfer-monitor/
├── models/
│   ├── __init__.py
│   └── security_event.py   # Canonical SecurityEvent data model & validation
├── core/
│   ├── __init__.py
│   ├── event_bus.py        # In-process pub/sub EventBus
│   └── event_normalizer.py # Telemetry normalization layer
├── config.py               # Configuration management
├── database.py             # SQLite database layer (transfers, alerts, security_events)
├── logger.py               # Structured JSON logging
├── fs_monitor.py           # Real-time local filesystem monitor
├── sftp_monitor.py         # SFTP/SSH listener (simulation mode)
├── ftp_monitor.py          # FTP/FTPS listener (simulation mode)
├── https_monitor.py        # HTTPS/TLS listener (simulation mode)
├── encryption_auditor.py   # Certificate & cipher auditing
├── access_logger.py        # Access control logging
├── integrity_checker.py    # File hash verification
├── alert_engine.py         # Real-time alert detection & rule evaluation
├── report_generator.py     # Markdown security audit report generator
├── cli_dashboard.py        # Terminal dashboard
├── main.py                 # Application entry point & orchestration
├── requirements.txt        # Python dependencies
├── .env.example            # Configuration template
└── README.md               # Documentation
```

## Database Schema

The system uses SQLite with the following tables:

- **security_events**: Canonical normalized security events (SFTM v0.2 unified architecture)
- **transfers**: File transfer records
- **alerts**: Security alerts
- **access_logs**: Access audit trail
- **encryption_audits**: Encryption validation records

## Alert Severities

| Level | Description |
|-------|-------------|
| `low` | Informational anomalies (large files, unusual times) |
| `medium` | Notable events (rapid transfers) |
| `high` | Security concerns (failed auth, permission denied) |
| `critical` | Critical issues (integrity failure, malware) |

## Log Files

- `logs/sftm.log` - All structured JSON logs
- `logs/errors.log` - Error-level and above

## API Usage

```python
from config import Config
from database import Database
from integrity_checker import IntegrityChecker

config = Config.load()
db = Database(config.database.path)
checker = IntegrityChecker(config, db, logger)

# Verify file integrity
verified, error = checker.verify_integrity("file.txt", "expected_hash")
```


## Workflow & Architecture

### Practical Workflow
1. **Monitor File System**: Detect copy, move, delete, and modification events.
2. **Classify Event**: Identify whether the event involves sensitive or normal files.
3. **Integrity Hashing**: Compute hash before and after transfer.
4. **Authorization Check**: Validate whether the event is allowed or suspicious.
5. **Logging & Alerting**: Record event details and trigger alerts if necessary.
6. **Final Reporting**: Provide a comprehensive audit log and summary report.

### Visual Flow
```mermaid
graph TD
    START((START)) --> Monitor[Monitor File System Events]
    Monitor --> Sensitive{Is File Sensitive?}
    Sensitive -- Yes --> Check[Run Hash & Authorization Check]
    Sensitive -- No --> Log[Log Event]
    Check --> Authorized{Is Movement Authorized?}
    Authorized -- Yes --> Log
    Authorized -- No --> Alert[Generate Alert + Log]
    Log --> Report[Create Final Audit Report]
    Alert --> Report
    Report --> END((END))
```

## License

MIT
