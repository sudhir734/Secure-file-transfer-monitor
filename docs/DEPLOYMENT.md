# SFTM Deployment & Operations Guide (Phase 30)

This guide documents the standardized, reproducible deployment procedures for the **Secure File Transfer Monitor (SFTM)** across bare metal, virtual machines, and Docker container environments.

---

## 1. Quick Start (Local / Bare Metal)

### Linux / macOS
```bash
chmod +x scripts/setup.sh
./scripts/setup.sh
python main.py start
```

### Windows (PowerShell / Command Prompt)
```cmd
scripts\setup.bat
python main.py start
```

---

## 2. Docker & Containerized Deployment

### Standalone Container (SQLite)
```bash
docker-compose up -d --build
```

### Enterprise Cluster (PostgreSQL + Multi-Worker Ingestion)
```bash
docker-compose --profile enterprise up -d --build
```

### Verify Container Health
```bash
docker-compose ps
python scripts/health_check.py
```

---

## 3. Network Ports & Firewall Rules

| Port | Protocol | Purpose | Direction |
|:---:|:---:|:---|:---:|
| **`8080`** | TCP (HTTP) | SOC Web Dashboard & REST API | Inbound |
| **`2222`** | TCP (SSH) | Embedded Paramiko SFTP Telemetry Listener | Inbound |
| **`2121`** | TCP (FTP) | FTPS Secure File Transfer Listener | Inbound |
| **`8443`** | TCP (HTTPS)| Web Transfer TLS Telemetry Listener | Inbound |
| **`5432`** | TCP | PostgreSQL Database (Enterprise mode) | Internal |
| **`514`**  | UDP/TCP | SIEM Syslog Forwarder (Splunk / ArcSight) | Outbound |

---

## 4. Operational Maintenance & Liveness Probes

- **Liveness Probe:** `python scripts/health_check.py` (returns exit code 0 if healthy).
- **Adversary Emulation Regression:** `python main.py emulate`
- **Full Security Certification:** `python scripts/run_certification.py`
- **Performance Benchmark:** `python main.py benchmark`
