# Secure File Transfer Monitor (SFTM)

[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-blue.svg)](https://www.python.org/downloads/)
[![Architecture](https://img.shields.io/badge/Architecture-Event--Driven-green.svg)](docs/ARCHITECTURE.md)
[![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-100%25%20Empirical-purple.svg)](docs/DETECTION_CATALOG.md)
[![Forensics](https://img.shields.io/badge/Forensic%20Integrity-SHA256%20Chain-orange.svg)](docs/CERTIFICATION_REPORT.md)
[![Certification](https://img.shields.io/badge/Status-CERT--001%20PASSED-success.svg)](docs/CERTIFICATION_REPORT.md)

A production-grade, event-driven security monitoring and behavioral detection platform designed to track, audit, and secure multi-protocol file movement (**SFTP, FTPS, HTTPS, Filesystem**) against insider threats, data exfiltration, credential abuse, and unauthorized tampering.

---

## 📑 Project Documentation Index

- 🏛️ **[System Architecture & Data Flows](docs/ARCHITECTURE.md)**: Detailed component breakdown, event pipeline, and threading models.
- 🎯 **[Continuous Detection Catalog](docs/DETECTION_CATALOG.md)**: Formal detection engineering contracts for all MITRE ATT&CK rules.
- 📊 **[Implementation Status & Reality Audit](docs/IMPLEMENTATION_STATUS.md)**: Component-by-component reality audit with empirical proof.
- ⚡ **[Performance & Capacity Benchmark](docs/PERFORMANCE_RESULTS.md)**: EPS throughput, latency percentiles (P50/P90/P95/P99), and resource profiles.
- 🏆 **[End-to-End Security Certification](docs/CERTIFICATION_REPORT.md)**: Official CERT-001 10-stage end-to-end certification report.
- 🚀 **[Deployment & Operations Guide](docs/DEPLOYMENT.md)**: Bare metal, virtual machines, and Docker Compose deployment instructions.
- 🔍 **[Independent Code & Security Review](docs/CODE_REVIEW.md)**: Security findings, input validation, and threat model analysis.
- 🔒 **[Threat Model & Trust Boundaries](THREAT_MODEL.md)**: Threat surfaces, adversary attack vectors, and mitigations.

---

## 🏗️ End-to-End Security Architecture

```mermaid
graph TD
    subgraph MultiProtocolSensors ["Multi-Protocol Telemetry Sensors"]
        FS[Filesystem Watchdog Sensor]
        SFTP[Embedded Paramiko SFTP Listener :2222]
        FTP[FTPS Protocol Listener :2121]
        HTTPS[HTTPS TLS Web Transfer :8443]
    end

    subgraph NormalizationPipeline ["Event Pipeline & Resilience"]
        EN[EventNormalizer]
        DLQ[DeadLetterStore]
        REQ[ResilientEventQueue]
        FAC[ForensicAuditChain SHA-256]
    end

    subgraph AnalyticalEngine ["Detection & Correlation Engine"]
        DE[SlidingWindow DetectionEngine]
        DLP[ContentInspector / Luhn DLP]
        TI[ThreatIntelligence Feeds]
        UEBA[UEBA Baseline Engine]
        IC[Behavioral IncidentCorrelator]
    end

    subgraph ForensicsAndOperations ["Operations, Forensics & SIEM"]
        DB[(SQLite / PostgreSQL Store)]
        TH[SOC ThreatHunting Engine]
        SIEM[SiemForwarder CEF / Syslog]
        DASH[SOC Web Dashboard / CLI]
    end

    FS -->|Raw Event| EN
    SFTP -->|Socket Telemetry| EN
    FTP -->|Socket Telemetry| EN
    HTTPS -->|TLS Proxy Event| EN

    EN -->|Malformed Payload| DLQ
    EN -->|Canonical SecurityEvent| REQ
    REQ --> FAC
    FAC --> DB
    FAC --> DE

    DE --> DLP
    DE --> TI
    DE --> UEBA
    DE -->|Triggered Detection| IC
    
    IC -->|Multi-Stage Incident| DB
    IC --> SIEM
    DB --> TH
    DB --> DASH
```

---

## 🚀 Quick Start & CLI Operations

### 1. Installation
```bash
# Clone the repository
git clone https://github.com/sudhir734/Secure-file-transfer-monitor-main.git
cd Secure-file-transfer-monitor-main

# Run automated setup
python scripts/health_check.py
```

### 2. Operational CLI Commands

| Command | Purpose |
|:---|:---|
| **`python main.py start`** | Start live multi-protocol listeners, filesystem sensor, and detection engine. |
| **`python main.py purple-lab`** | Run the complete **10-Step Master Purple Team Defense Lifecycle**. |
| **`python main.py emulate`** | Execute the **8 Adversary Emulation Scenarios** (`SCN-001` - `SCN-008`) and render MITRE coverage matrix. |
| **`python main.py benchmark`** | Run the calibrated **Throughput, Latency & Capacity Benchmark** (500 events). |
| **`python main.py health`** | Verify **Collector Heartbeats & Pipeline Loss Rate** ($0.00\%$ loss). |
| **`python main.py tamper-check`** | Run **SHA-256 Artifact Integrity Baseline Check** on rules and config. |
| **`python main.py dashboard`** | Launch the interactive **CLI Terminal SOC Dashboard**. |
| **`python scripts/run_certification.py`** | Execute the full **CERT-001 Security Certification Suite**. |

---

## 🛡️ MITRE ATT&CK Detection Matrix (Empirically Validated)

| Rule ID | MITRE Technique | Technique Name | Telemetry Source | Empirical Status |
|:---|:---:|:---|:---|:---:|
| **`SFTM-EXFIL-001`** | `T1048.003` | Exfiltration Over Alternative Protocol | SFTP / FTP / HTTPS | 🟢 **PASS** |
| **`SFTM-AUTH-001`** | `T1110.001` | Password Guessing / Brute Force | SFTP / FTP / HTTPS | 🟢 **PASS** |
| **`SFTM-PATH-001`** | `T1083` | File and Directory Discovery | Filesystem / Transfer | 🟢 **PASS** |
| **`SFTM-DLP-001`** | `T1552` | Unsecured Credentials (Secrets / PCI) | Content Inspector (Luhn) | 🟢 **PASS** |
| **`SFTM-ARCH-001`** | `T1560.001` | Archive via Utility (Staging) | Filesystem / Transfer | 🟢 **PASS** |
| **`SFTM-INTEL-001`** | `T1204` | Malicious File Execution | Threat Intel Feeds | 🟢 **PASS** |
| **`SFTM-TIME-001`** | `T1078` | Valid Accounts (After-Hours Anomaly) | Event Timestamp | 🟢 **PASS** |
| **`SFTM-INTEG-001`** | `T1565.001` | Stored Data Manipulation | Integrity Checker | 🟢 **PASS** |
| **`SFTM-TLS-001`** | `T1040` | Network Sniffing (Weak TLS / Ciphers)| TLS Handshake Auditor | 🟢 **PASS** |

---

## 🧪 Comprehensive Automated Test Suites

SFTM maintains an exhaustive suite of **48 automated unit, integration, and regression test suites**:

```bash
# Run complete test suite
python -m unittest discover tests/
```

Key verification test suites:
- `tests/test_phase10_forensic_chain.py`: Cryptographic SHA-256 hash continuity proof.
- `tests/test_phase12_ftp_real_telemetry.py`: Live FTPS listener telemetry ingestion.
- `tests/test_phase13_https_real_telemetry.py`: Live HTTPS multipart file upload auditing.
- `tests/test_phase14_sftp_ssh_telemetry.py`: Live Paramiko SSH/SFTP socket telemetry.
- `tests/test_phase16_detection_regression.py`: Positive, negative, and boundary detection tests.
- `tests/test_phase20_threat_hunting.py`: Universal multi-field search and timeline hunting.
- `tests/test_phase22_adversary_emulation.py`: 8 adversary emulation attack scenarios.
- `tests/test_phase23_resilience_failure.py`: Bounded queues, dead-letters, backpressure, lock retries.
- `tests/test_phase24_benchmark.py`: EPS throughput and P50/P90/P95/P99 latency distribution.
- `tests/test_phase25_purple_lab.py`: 10-step full security defense lifecycle.
- `tests/test_phase29_certification.py`: CERT-001 end-to-end security certification.

---

## 🔒 Security & Forensic Guarantees

1. **Deterministic Canonical Serialization**: Security events are encoded using strict, deterministic JSON serialization ensuring identical SHA-256 digests across platforms.
2. **Cryptographic Tamper-Evidence**: Evidence chains link events cryptographically: $H_n = \text{SHA256}(H_{n-1} \parallel \text{Event}_n)$. Any retroactive modification or record deletion immediately breaks the chain.
3. **Resilient Quarantine**: Hostile or corrupt event payloads are isolated to `DeadLetterStore` without disrupting operational worker threads.
4. **Zero Telemetry Loss**: Pipeline loss monitor enforces $0.00\%$ loss across Ingest $\rightarrow$ Normalize $\rightarrow$ Persist $\rightarrow$ Detect $\rightarrow$ Correlate.
