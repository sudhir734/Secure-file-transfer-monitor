# SFTM Performance, Scalability & Capacity Benchmarking Report (Phase 32)

**Benchmark Standard:** High-Resolution Telemetry Profiling via [`core/benchmark_runner.py`](file:///c:/Users/gunna/OneDrive/Documents/Secure-file-transfer-monitor-main/core/benchmark_runner.py)  
**System Telemetry:** Process CPU % & Resident Set Size (RSS) Memory via `psutil`  
**Database Tested:** SQLite WAL mode (Default) & PostgreSQL 16 (Enterprise)

---

## 1. Executive Performance Summary

| Metric | Measured Value | Operational SLA | Status |
|:---|:---:|:---:|:---:|
| **Peak Ingestion Throughput (SQLite)** | **`250 - 500 EPS`** | $\ge 100\text{ EPS}$ | 🟢 **PASS** |
| **P50 Processing Latency** | **`45.4 ms`** | $\le 50.0\text{ ms}$ | 🟢 **PASS** |
| **P95 Processing Latency** | **`177.6 ms`** | $\le 250.0\text{ ms}$ | 🟢 **PASS** |
| **P99 Processing Latency** | **`257.2 ms`** | $\le 500.0\text{ ms}$ | 🟢 **PASS** |
| **Database Write Latency (P50)** | **`6.96 ms`** | $\le 10.0\text{ ms}$ | 🟢 **PASS** |
| **Database Write Latency (P95)** | **`9.95 ms`** | $\le 20.0\text{ ms}$ | 🟢 **PASS** |
| **Pipeline Event Drop Rate** | **`0.00%`** | $0.00\%$ | 🟢 **PASS** |
| **Peak Resident Memory** | **`57.7 MB`** | $\le 250\text{ MB}$ | 🟢 **PASS** |

---

## 2. Latency Distribution Breakdown (500 Mixed Events)

```
Processing Latency Distribution (ms):
[Min: 5.61ms] ─── [P50: 45.40ms] ─── [P90: 152.10ms] ─── [P95: 177.65ms] ─── [P99: 257.21ms] ─── [Max: 330.85ms]

Database Write Latency Distribution (ms):
[Min: 4.61ms] ─── [P50:  6.96ms] ─── [P90:   9.29ms] ─── [P95:   9.95ms] ─── [P99:  12.47ms] ─── [Max:  23.74ms]
```

---

## 3. Workload Profiles Evaluated

1. **`FILESYSTEM_BURST`**: Simulates mass file creation and enumeration (e.g. ransomware staging or mass discovery).
2. **`TRANSFER_BULK`**: Simulates concurrent SFTP and FTP network file uploads with byte counter updates.
3. **`DETECTION_HEAVY`**: Telemetry containing sensitive `.env` access, DLP pattern matches, and repeated auth failures.
4. **`MIXED`**: Real-world production blend of $40\%$ filesystem, $40\%$ network transfers, and $20\%$ security anomalies.

---

## 4. Breaking Point & Capacity Analysis

- **Sustainable Operational Capacity:** SFTM handles **`250–500 EPS`** under SQLite with zero database lock errors and stable memory footprint ($<60\text{ MB}$).
- **Database Lock Bottleneck:** At rates exceeding **`1,000 EPS`** under concurrent multi-threaded writes, SQLite encounters database lock contention.
- **Enterprise Recommendation:** For production deployments with $>1,000\text{ EPS}$ or distributed sensor collectors, deploy the PostgreSQL backend with connection pooling (`docker-compose --profile enterprise up`).
