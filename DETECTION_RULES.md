# SFTM Detection Rule Catalog & Engineering Specifications

This catalog documents the active detection rules deployed in the SFTM Detection Engine, including their trigger conditions, thresholds, severity ratings, and mapped MITRE ATT&CK techniques.

---

## 1. Rule Catalog Summary

| Rule ID | Rule Name | Severity | MITRE ATT&CK Technique | Category |
|---|---|---|---|---|
| **SFTM-AUTH-001** | Repeated Authentication Failures | High | **T1110.001** (Password Guessing) | Credential Access |
| **SFTM-EXFIL-001** | Large Single-Event File Exfiltration | Critical | **T1048.003** (Exfiltration Over Protocol) | Exfiltration |
| **SFTM-PATH-001** | Sensitive Directory Access Attempt | High | **T1083** (File & Directory Discovery) | Discovery |
| **SFTM-ARCH-001** | Compressed Archive Staging | Medium | **T1560.001** (Archive Collected Data) | Collection |
| **SFTM-INTEG-001** | Cryptographic File Hash Mismatch | Critical | **T1565.001** (Stored Data Manipulation) | Impact |
| **SFTM-TLS-001** | Insecure / Deprecated TLS Protocol | Medium | **T1573** (Encrypted Channel Weakness) | Command & Control |
| **SFTM-BEH-001** | Slow-and-Low Multi-Chunk Exfiltration | High | **T1048.003** (Exfiltration Over Protocol) | Behavioral |
| **SFTM-BEH-002** | Rapid File Access Velocity Spike | High | **T1005** (Data from Local System) | Behavioral |

---

## 2. Rule Specifications

### SFTM-AUTH-001: Repeated Authentication Failures
- **Description:** Detects brute-force credential stuffing and password guessing over SSH, SFTP, FTP, or HTTPS.
- **Trigger Logic:** $\ge 5$ authentication failures from the same `source_ip` or targeting the same `username` within a 60-second sliding window.
- **MITRE Technique:** `T1110.001` (Brute Force: Password Guessing).
- **Default Severity:** `HIGH` (Promoted to `CRITICAL` if followed by a successful login within 300 seconds).

### SFTM-EXFIL-001: Large Single-Event File Exfiltration
- **Description:** Detects anomalous high-volume outbound file movement across network transfer protocols.
- **Trigger Logic:** Single transfer event with `file_size` $\ge 50\text{ MB}$ ($52,428,800\text{ bytes}$) over `SFTP`, `FTP`, or `HTTPS`.
- **MITRE Technique:** `T1048.003` (Exfiltration Over Unencrypted/Alternative Protocol).
- **Default Severity:** `CRITICAL`.

### SFTM-PATH-001: Sensitive Directory Access Attempt
- **Description:** Detects unauthorized reads, writes, or downloads targeting protected system and configuration paths.
- **Trigger Logic:** File path contains sensitive indicators (`/sensitive/`, `.env`, `id_rsa`, `/etc/shadow`, `database.config`).
- **MITRE Technique:** `T1083` (File and Directory Discovery).
- **Default Severity:** `HIGH`.

### SFTM-ARCH-001: Compressed Archive Staging
- **Description:** Detects adversary staging and compression of harvested data prior to exfiltration.
- **Trigger Logic:** Creation or modification of archive formats (`.zip`, `.tar.gz`, `.7z`, `.rar`, `.bz2`) in temporary or staging directories.
- **MITRE Technique:** `T1560.001` (Archive via Utility).
- **Default Severity:** `MEDIUM` (Escalated to `CRITICAL` when correlated with subsequent network transfer).

### SFTM-BEH-001: Slow-and-Low Multi-Chunk Exfiltration
- **Description:** Bypasses single-event threshold evasion by aggregating cumulative transferred bytes across sliding time windows.
- **Trigger Logic:** Cumulative outbound transfer volume $\ge 50\text{ MB}$ within a 15-minute sliding window, even if individual transfers are split into $<20\text{ MB}$ chunks.
- **MITRE Technique:** `T1048.003` (Exfiltration Over Protocol).
- **Default Severity:** `HIGH`.

### SFTM-BEH-002: Rapid File Access Velocity Spike
- **Description:** Detects automated mass collection or ransomware traversal activity.
- **Trigger Logic:** An entity touches $\ge 50$ distinct files within a 15-minute sliding window.
- **MITRE Technique:** `T1005` (Data from Local System).
- **Default Severity:** `HIGH`.
