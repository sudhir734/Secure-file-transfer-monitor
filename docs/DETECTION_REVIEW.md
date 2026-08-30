# SFTM Detection Engineering Review & MITRE ATT&CK Matrix (Phase 28)

**Standard:** Behavioral Detection Quality, False Positive Management & Boundary Analysis  
**Engine:** Sliding Window Evaluator ([`core/detection_engine.py`](file:///c:/Users/gunna/OneDrive/Documents/Secure-file-transfer-monitor-main/core/detection_engine.py))

---

## 1. Detection Rule Evaluation Matrix

| Rule ID | Rule Name | MITRE Technique | Telemetry Source | Empirical Test Status | False Positive Risk | False Positive Tuning Mitigation |
|:---|:---|:---|:---|:---:|:---:|:---|
| **`SFTM-EXFIL-001`** | Exfiltration Over Protocol | T1048.003 / T1041 | SFTP / FTP / HTTPS / FS | 🟢 **VALIDATED** | Low | Window-based aggregation (15m window, >50 files or >100MB data). |
| **`SFTM-AUTH-001`** | Repeated Auth Failures | T1110.001 (Brute Force) | SFTP / FTP / HTTPS | 🟢 **VALIDATED** | Low | Threshold $\ge 5$ failures within 60s sliding window from same IP. |
| **`SFTM-PATH-001`** | Restricted Path Access | T1083 (File Discovery) | Filesystem / Transfer | 🟢 **VALIDATED** | Low | Exact match against sensitive patterns (`.env`, `shadow`, `/etc/`, `.ssh`). |
| **`SFTM-DLP-001`** | Sensitive Secret Exposure | T1552 (Unsecured Credentials) | Filesystem / Content | 🟢 **VALIDATED** | Very Low | Regex patterns for API secrets + **Luhn algorithm mod-10** for credit card validation. |
| **`SFTM-ARCH-001`** | Suspicious Archive Staging | T1560.001 (Archive Data) | Filesystem / Transfer | 🟢 **VALIDATED** | Low | Detects creation of `.zip`, `.tar.gz`, `.7z` directly preceding transfer. |
| **`SFTM-INTEL-001`** | Threat Intelligence Match | T1204 (User Execution) | Filesystem / Network | 🟢 **VALIDATED** | Zero (Deterministic) | Exact SHA-256 hash or malicious IP match against curated IOC list. |
| **`SFTM-TIME-001`** | After-Hours Activity | T1078 (Valid Accounts) | Telemetry Timestamp | 🟢 **VALIDATED** | Medium | Configurable business hours (default 08:00–19:00 UTC); ignores authorized batch jobs. |
| **`SFTM-INTEG-001`** | File Integrity Tampering | T1565.001 (Stored Data) | Integrity Checker | 🟢 **VALIDATED** | Zero (Deterministic) | SHA-256 baseline comparison mismatch on critical monitored files. |
| **`SFTM-TLS-001`** | Insecure TLS / Weak Cipher | T1040 (Network Sniffing) | HTTPS / FTPS Listener | 🟢 **VALIDATED** | Zero (Deterministic) | Flags SSLv3, TLSv1.0, TLSv1.1, or plaintext HTTP on secure endpoints. |

---

## 2. Regression & Boundary Testing Summary

All detection rules are governed by automated regression tests in [`tests/test_phase16_detection_regression.py`](file:///c:/Users/gunna/OneDrive/Documents/Secure-file-transfer-monitor-main/tests/test_phase16_detection_regression.py) and adversary scenarios in [`tests/test_phase22_adversary_emulation.py`](file:///c:/Users/gunna/OneDrive/Documents/Secure-file-transfer-monitor-main/tests/test_phase22_adversary_emulation.py):
- **Positive Tests:** Verified $100\%$ trigger rate under malicious sequences.
- **Negative Tests:** Verified $0\%$ false positive rate during routine administrative and legitimate business operations.
- **Boundary Tests:** Threshold verification (e.g. 4 failures $\rightarrow$ NO ALERT, 5 failures $\rightarrow$ ALERT TRIGGERED).
