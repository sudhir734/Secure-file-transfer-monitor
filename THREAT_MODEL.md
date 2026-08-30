# SFTM Threat Model & Risk Analysis

## 1. Protected Enterprise Assets

| Asset Classification | Description | Impact of Compromise |
|---|---|---|
| **High-Value Data & Configs** | Database credentials, `.env` secrets, private SSH keys, proprietary files. | **CRITICAL** (Total data breach / privilege escalation) |
| **Data Integrity & Files** | Production application binaries, documents, ledgers. | **CRITICAL** (Unauthorized tampering / backdoors) |
| **Audit Logs & Telemetry** | Historical SecurityEvents, incident records, evidence databases. | **HIGH** (Forensic blind spots / regulatory penalties) |
| **Transfer Infrastructure** | SFTP listeners, FTP servers, HTTPS ingestion endpoints. | **HIGH** (Service denial / lateral movement staging) |

---

## 2. Adversary Threats & Attack Vectors

```
┌─────────────────────────┐     1. Brute Force      ┌─────────────────────────┐
│ Adversary / Rogue User  │ ──────────────────────► │ SFTP / FTP / SSH Server │
└───────────┬─────────────┘                         └────────────┬────────────┘
            │                                                    │
            │ 2. Discovery & Collection                          │ 3. Unauthorized Transfer
            ▼                                                    ▼
┌─────────────────────────┐                         ┌─────────────────────────┐
│ Sensitive Files (.env)  │ ──► [Compressed Archive] ──► Exfiltration Channel │
└─────────────────────────┘                         └─────────────────────────┘
```

### Threat 1: Credential Brute-Forcing & Account Takeover
- **Adversary Goal:** Exploit weak or default passwords on SFTP/FTP/SSH services.
- **SFTM Defense:** Socket-level interception capturing authentication failures, enforcing 5-attempt thresholds (`SFTM-AUTH-001`), and correlating with subsequent logins.

### Threat 2: High-Volume and Slow-and-Low Data Exfiltration
- **Adversary Goal:** Transfer intellectual property or sensitive customer records to unauthorized external destinations.
- **SFTM Defense:** Dual-tier detection (Single-event $\ge 50\text{ MB}$ thresholds + multi-window sliding behavioral aggregation across 1m, 5m, 15m, 1h, 24h).

### Threat 3: File Tampering & Data Corruption
- **Adversary Goal:** Alter configuration files, inject unauthorized code, or overwrite ledgers.
- **SFTM Defense:** Chunked SHA-256 cryptographic hash auditing before and after file operations.

### Threat 4: Forensic Evidence Tampering
- **Adversary Goal:** Modify or delete database audit records to eliminate post-incident investigation trails.
- **SFTM Defense:** Cryptographic SHA-256 hash chaining: $\text{EventHash}_n = \text{SHA-256}(\text{PreviousHash}_{n-1} \,\|\, \text{CanonicalEventData}_n)$.

---

## 3. Visibility Boundaries & Scope

- **Monitored Scope:** Monitored local directories (inotify/Watchdog), dedicated SFTP socket services, embedded FTP servers, and integrated HTTP/HTTPS endpoints.
- **Explicit Visibility Limitation:** SFTM is an application and host-level security monitoring system. It does not perform passive full-packet deep inspection of unintercepted third-party browser traffic.
