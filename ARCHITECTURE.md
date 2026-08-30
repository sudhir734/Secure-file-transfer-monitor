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
│  │ (Watchdog inotify)    │ (Paramiko SSH)      │ (Socket Server)   │ (TLS Context)  │  │
│  └──────────┬────────────┴──────────┬──────────┴─────────┬─────────┴────────┬───────┘  │
└─────────────┼───────────────────────┼────────────────────┼──────────────────┼──────────┘
              ▼                       ▼                    ▼                  ▼
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                                  EVENT NORMALIZER                                      │
│  • Enforces 9 Mandatory Canonical Fields: event_id, timestamp, source, event_type,    │
│    user, source_ip, resource, action, metadata.                                        │
│  • Quarantines corrupt payloads to Dead-Letter Queue without crashing the pipeline.   │
└──────────────────────────────────────────┬─────────────────────────────────────────────┘
                                           ▼
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                          HIGH-THROUGHPUT EVENT BUS ROUTER                              │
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
│  • Adaptive Light/Dark Surface Contrast (#ffffff on dark, #000000 on light)           │
│  • Expiring Rule Suppressions & Detection Precision Analytics                          │
└────────────────────────────────────────────────────────────────────────────────────────┘
```

---

## 3. Core Subsystems

### 3.1 Telemetry Ingestion & Normalization
- **Filesystem Sensor (`fs_monitor.py`):** Real-time monitoring via OS-native file events, calculating SHA-256 digests on write.
- **SFTP Telemetry Sensor (`sftp_monitor.py`):** Embedded Paramiko SSH server intercepting authentication, session keys, and file transfers over live sockets.
- **FTP/FTPS Sensor (`ftp_monitor.py`):** Embedded RFC 959 socket parser intercepting `USER`, `PASS`, `STOR`, `RETR`, and `DELE` commands.
- **HTTPS/TLS Sensor (`https_monitor.py`):** Embedded HTTP/HTTPS endpoint capturing request metadata, client IP headers, and TLS cipher suites.

### 3.2 Detection & Behavioral Analytics
- **Detection Engine (`core/detection_engine.py`):** Evaluates deterministic signature rules mapped to MITRE ATT&CK techniques.
- **Behavioral Analytics (`core/behavioral_engine.py`):** Maintains sliding time-window aggregators (1m, 5m, 15m, 1h, 24h) to detect slow-and-low exfiltration and anomalous file access velocity spikes.
- **Cross-Protocol Correlator (`core/cross_protocol_correlator.py`):** Correlates multi-source events spanning Filesystem $\rightarrow$ Archive Staging $\rightarrow$ Network Exfiltration into unified high-confidence incidents.

### 3.3 Evidentiary Integrity & Forensic Hash Chaining
- **Canonical Serialization (`core/audit_chain.py`):** Deterministic JSON encoding (sorted keys, uniform timestamp formats) eliminates dictionary serialization divergence.
- **Chained Digest Formula:**
  $$\text{EventHash}_n = \text{SHA-256}\Big(\text{PreviousHash}_{n-1} \,\|\, \text{CanonicalEventData}_n\Big)$$
- **Tamper Verification (`verify_evidence_chain`):** Automatically detects modified payloads, deleted records, or reordered event rows.

---

## 4. Honest Capability Matrix

| Capability | Engineering Implementation Status | Production Scope |
|---|---|---|
| **Filesystem Monitoring** | **Real / Production** | Native inotify/ReadDirectoryChangesW watcher |
| **SHA-256 File Integrity** | **Real / Production** | Chunked cryptographic file hashing |
| **Detection Engine & Rules** | **Real / Production** | Threshold, pattern, and MITRE mapping rules |
| **Behavioral Analytics** | **Real / Production** | Multi-tier sliding time-window aggregation |
| **SFTP/SSH Telemetry** | **Real / Live Sensor** | Embedded Paramiko socket listener |
| **FTP/FTPS Telemetry** | **Real / Live Sensor** | Embedded RFC 959 socket server |
| **HTTPS/TLS Telemetry** | **Real / Live Sensor** | Integrated controlled server & endpoint monitoring |
| **Forensic Hash Chaining** | **Real / Tamper-Evident** | SHA-256 canonical event chaining |
| **Purple Team Adversary Emulation** | **Real / Live Sandboxes** | 8 automated multi-stage attack scenarios |
| **Threat Hunting Query Engine** | **Real / Production** | Multi-field search, entity profiling, and pivoting |
| **Automated Active Blocking (IPS)**| **Out of Scope / Roadmap** | SFTM is an observability and detection platform |
