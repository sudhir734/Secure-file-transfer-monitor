# SFTM System Architecture & Data Engineering Design

## 1. Overview
The **Secure File Transfer Monitoring System (SFTM)** is an enterprise-grade security monitoring and detection engineering platform. It ingests multi-protocol file-transfer and filesystem telemetry, normalizes events into a unified schema, performs deterministic threshold and multi-window behavioral analytics, correlates multi-source signals into chronological incidents, and guarantees evidentiary integrity via cryptographic SHA-256 hash chaining.

---

## 2. End-to-End Pipeline Architecture

```
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                                 TELEMETRY SENSORS                                      │
│  ┌───────────────────────┬─────────────────────┬───────────────────┬────────────────┐  │
│  │ Local Filesystem      │ Real SFTP Server    │ Real FTP/FTPS     │ Real HTTPS/TLS │  │
│  │ (Watchdog inotify)    │ (Paramiko SSH :2222)│ (Socket Server)   │ (TLS Context)  │  │
│  └──────────┬────────────┴──────────┬──────────┴─────────┬─────────┴────────┬───────┘  │
└─────────────┼───────────────────────┼────────────────────┼──────────────────┼──────────┘
              ▼                       ▼                    ▼                  ▼
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                                  EVENT NORMALIZER                                      │
│  • Enforces Mandatory Canonical Fields: event_id, timestamp, source, event_type,       │
│    user, source_ip, resource, action, metadata.                                        │
│  • Quarantines corrupt payloads to DeadLetterStore without crashing the pipeline.      │
└──────────────────────────────────────────┬─────────────────────────────────────────────┘
                                           ▼
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                          HIGH-THROUGHPUT RESILIENT QUEUE                               │
│  • Bounded In-Memory Queue (1,000 Capacity) with Backpressure Telemetry                │
│  • Database Retry Executor with Exponential Backoff (10ms -> 20ms -> 40ms)             │
└──────┬───────────────────┬───────────────────┬───────────────────┬─────────────────────┘
       ▼                   ▼                   ▼                   ▼
┌──────────────┐    ┌──────────────┐    ┌──────────────┐    ┌──────────────────────────┐
│  DETECTION   │    │  BEHAVIORAL  │    │ CROSS-PROTO  │    │  TAMPER-EVIDENT FORENSIC │
│    ENGINE    │    │    ENGINE    │    │  CORRELATOR  │    │        HASH CHAIN        │
│ • Thresholds │    │ • 1m-24h Win │    │ • Kill Chain │    │  H_n = SHA256(H_{n-1} || │
│ • MITRE Map  │    │ • Slow Exfil │    │ • Score >=60 │    │        Canonical_JSON)   │
└──────┬───────┘    └──────┬───────┘    └──────┬───────┘    └──────────────┬───────────┘
       │                   │                   │                           │
       └───────────────────┴─────────┬─────────┴───────────────────────────┘
                                     ▼
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                        ALERT DEDUPLICATION & INCIDENT ENGINE                           │
│  • Deterministic SHA-256 Fingerprint: SHA256(RuleID || User || IP || Path || Time)     │
│  • 10-Minute Cooldown Window (Aggregates repeated detections into single incident)     │
└──────────────────────────────────────────┬─────────────────────────────────────────────┘
                                           ▼
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                     REST API & WEB SOC INVESTIGATION INTERFACE                         │
│  • Interactive Threat Hunting Engine & Chronological 20-Stage Attack Timelines         │
│  • Expiring Rule Suppressions & Detection Precision Analytics                          │
│  • Standard CEF and RFC 5424 Syslog SIEM Forwarding                                    │
└────────────────────────────────────────────────────────────────────────────────────────┘
```

---

## 3. Core Subsystems

### 3.1 Telemetry Ingestion & Normalization
- **Filesystem Sensor (`fs_monitor.py`):** Real-time monitoring via OS-native file events (`watchdog`), calculating SHA-256 digests on write.
- **SFTP Telemetry Sensor (`sftp_monitor.py`):** Embedded Paramiko SSH server intercepting authentication, session keys, and file transfers over live sockets (`:2222`).
- **FTP/FTPS Sensor (`ftp_monitor.py`):** Embedded RFC 959 / 4217 socket handler intercepting `USER`, `PASS`, `STOR`, `RETR`, and `DELE` commands (`:2121`).
- **HTTPS Sensor (`https_monitor.py`):** Multipart file upload TLS listener and version auditor (`:8443`).
- **Canonical Normalizer (`core/event_normalizer.py`):** Converts heterogeneous raw events into strict `SecurityEvent` schema with resilient fallbacks.

### 3.2 Detection & Behavioral Analytics
- **Sliding Window Detection Engine (`core/detection_engine.py`):** Evaluates multi-window thresholds (1m, 5m, 15m, 1h, 24h).
- **Rules Catalog (`core/rules_catalog.py`):** Comprehensive catalog of 12 MITRE ATT&CK rules.
- **Content Inspector & DLP (`core/content_inspector.py`):** Secret pattern scanning + **Luhn algorithm (mod 10)** payment card validation.
- **Threat Intelligence (`threat_intel.py`):** In-memory SHA-256 and IP IOC feeds matching telemetry in real time.
- **UEBA Engine (`core/ueba_engine.py`):** Statistical baseline profiles calculating Z-score volume anomalies.

### 3.3 Forensic Cryptography & Evidence Chain
- **Forensic Audit Chain (`core/audit_chain.py`):** Cryptographic block chaining: $H_n = \text{SHA256}(H_{n-1} \parallel \text{EventID} \parallel \text{Timestamp} \parallel \text{CanonicalPayload})$.
- **Artifact Integrity Guard (`core/tamper_detector.py`):** Continuous SHA-256 baseline monitoring on rules and configuration files.

### 3.4 Resilience & Scalability
- **Telemetry Health Monitor (`core/health_monitor.py`):** Collector heartbeats and 5-stage pipeline loss rate accounting ($0.00\%$ loss).
- **Resilient Event Queue (`core/resilience_engine.py`):** Bounded queue, backpressure monitoring, and poison pill dead-lettering.
- **Benchmark Runner (`core/benchmark_runner.py`):** Calibrated load generator measuring EPS throughput and P50/P90/P95/P99 latency distribution.
- **Adversary Emulation Lab (`core/emulation_lab.py`):** 8 automated attack scenarios generating an empirical MITRE ATT&CK coverage matrix.
- **Security Certification (`core/certification_runner.py`):** Formal CERT-001 10-stage end-to-end security certification suite.
