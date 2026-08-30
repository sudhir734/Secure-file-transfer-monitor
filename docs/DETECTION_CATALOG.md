# SFTM Continuous Detection Validation Catalog (Phase 31)

**Standard:** Detection Engineering as Code & ATT&CK Empirical Validation  
**Regression Harness:** [`core/regression_runner.py`](file:///c:/Users/gunna/OneDrive/Documents/Secure-file-transfer-monitor-main/core/regression_runner.py) & [`core/emulation_lab.py`](file:///c:/Users/gunna/OneDrive/Documents/Secure-file-transfer-monitor-main/core/emulation_lab.py)

---

## 1. Detection Engineering Contract Matrix

Every detection rule in SFTM satisfies a formal testing contract:

### 1. `SFTM-EXFIL-001` — Large Volume Data Exfiltration
- **MITRE ATT&CK:** `T1048.003` (Exfiltration Over Unencrypted Non-C2 Protocol) / `T1041` (Exfiltration Over C2)
- **Telemetry Required:** `file_transfer`, `ftp.file.upload`, `sftp.file.upload`, `https_upload`
- **Detection Logic:** Total cumulative transferred bytes $\ge 50\text{ MB}$ or file transfer count $\ge 50$ within sliding window (15m).
- **Positive Test (`PT-001`):** Simulated 65MB data upload over FTP. $\rightarrow$ **DETECTED**
- **Negative Test (`NT-001`):** Routine 500KB file transfer. $\rightarrow$ **NOT DETECTED**
- **Boundary Test (`BT-001`):** 49MB transfer (No Alert), 50MB transfer (Alert Triggered).
- **Validation Status:** 🟢 **VALIDATED**

---

### 2. `SFTM-AUTH-001` — Repeated Authentication Brute Force
- **MITRE ATT&CK:** `T1110.001` (Password Guessing / Brute Force)
- **Telemetry Required:** `sftp.authentication.failure`, `ftp.authentication.failure`, `https.auth.failure`
- **Detection Logic:** $\ge 5$ failed login attempts from same `source_ip` within 60s sliding window.
- **Positive Test (`PT-002`):** 5 consecutive failed SSH/SFTP login attempts. $\rightarrow$ **DETECTED**
- **Negative Test (`NT-002`):** 1 isolated failed login followed by successful authentication. $\rightarrow$ **NOT DETECTED**
- **Boundary Test (`BT-002`):** 4 failed attempts (No Alert), 5th failed attempt (Alert Triggered).
- **Validation Status:** 🟢 **VALIDATED**

---

### 3. `SFTM-PATH-001` — Unauthorized Sensitive Path Access
- **MITRE ATT&CK:** `T1083` (File and Directory Discovery)
- **Telemetry Required:** `file_access`, `file_modify`, `file_create`
- **Detection Logic:** Access targeting restricted filesystem paths (`.env`, `/etc/shadow`, `/etc/passwd`, `.ssh/id_rsa`).
- **Positive Test (`PT-003`):** Read access to `/var/app/.env`. $\rightarrow$ **DETECTED**
- **Negative Test (`NT-003`):** Read access to `/var/app/public/index.html`. $\rightarrow$ **NOT DETECTED**
- **Validation Status:** 🟢 **VALIDATED**

---

### 4. `SFTM-DLP-001` — Sensitive Credential & Data Loss Exposure
- **MITRE ATT&CK:** `T1552` (Unsecured Credentials)
- **Telemetry Required:** Filesystem content inspection (`has_sensitive_content=True`)
- **Detection Logic:** Content inspection identifies AWS secrets, RSA private keys, or Luhn-valid credit card numbers.
- **Positive Test (`PT-004`):** File containing `AKIAIOSFODNN7EXAMPLE` staged for transfer. $\rightarrow$ **DETECTED**
- **Negative Test (`NT-004`):** File containing 16-digit non-Luhn serial numbers. $\rightarrow$ **NOT DETECTED**
- **Validation Status:** 🟢 **VALIDATED**

---

### 5. `SFTM-ARCH-001` — Suspicious Archive Staging
- **MITRE ATT&CK:** `T1560.001` (Archive Collected Data: Archive via Utility)
- **Telemetry Required:** `file_create`, `file_modify`, `file_transfer`
- **Detection Logic:** Creation or modification of `.zip`, `.tar.gz`, `.7z`, or `.rar` archive preceding transfer.
- **Positive Test (`PT-005`):** `vault_backup.tar.gz` created in staging directory. $\rightarrow$ **DETECTED**
- **Negative Test (`NT-005`):** Standard uncompressed `.txt` file created. $\rightarrow$ **NOT DETECTED**
- **Validation Status:** 🟢 **VALIDATED**

---

### 6. `SFTM-INTEL-001` — Threat Intelligence IOC Match
- **MITRE ATT&CK:** `T1204` (User Execution: Malicious File)
- **Telemetry Required:** SHA-256 file hash or connection `source_ip`
- **Detection Logic:** Telemetry hash or IP matches verified threat intelligence feed.
- **Positive Test (`PT-006`):** File with hash `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`. $\rightarrow$ **DETECTED**
- **Negative Test (`NT-006`):** File with unlisted legitimate hash. $\rightarrow$ **NOT DETECTED**
- **Validation Status:** 🟢 **VALIDATED**

---

### 7. `SFTM-TIME-001` — Anomalous After-Hours Activity
- **MITRE ATT&CK:** `T1078` (Valid Accounts)
- **Telemetry Required:** Event timestamp UTC
- **Detection Logic:** User file access or transfer occurring outside configured business hours (e.g. 03:30 UTC).
- **Positive Test (`PT-007`):** Access timestamped at 03:30 UTC on weekend. $\rightarrow$ **DETECTED**
- **Negative Test (`NT-007`):** Access timestamped at 14:00 UTC on Tuesday. $\rightarrow$ **NOT DETECTED**
- **Validation Status:** 🟢 **VALIDATED**

---

### 8. `SFTM-INTEG-001` — Critical File Integrity Violation
- **MITRE ATT&CK:** `T1565.001` (Data Manipulation: Stored Data Manipulation)
- **Telemetry Required:** `file_modify`, `file_delete`
- **Detection Logic:** Recomputed SHA-256 hash differs from stored cryptographic baseline.
- **Positive Test (`PT-008`):** Modified configuration byte in `core_config.json`. $\rightarrow$ **DETECTED**
- **Negative Test (`NT-008`):** Unmodified file read operation. $\rightarrow$ **NOT DETECTED**
- **Validation Status:** 🟢 **VALIDATED**

---

### 9. `SFTM-TLS-001` — Insecure Transport Protocol & Weak Ciphers
- **MITRE ATT&CK:** `T1040` (Network Sniffing)
- **Telemetry Required:** `https_session`, `ftps_session`
- **Detection Logic:** HTTPS or FTPS connection initiated using SSLv3, TLSv1.0, TLSv1.1, or plaintext fallbacks.
- **Positive Test (`PT-009`):** Connection with TLS version `TLSv1.0`. $\rightarrow$ **DETECTED**
- **Negative Test (`NT-009`):** Connection with `TLSv1.3` using modern AEAD cipher. $\rightarrow$ **NOT DETECTED**
- **Validation Status:** 🟢 **VALIDATED**
