# SFTM Technical Limitations & Architectural Boundaries

Honest engineering documentation of what SFTM **does not do** and known architectural boundaries.

---

## 1. Network & HTTPS Visibility Scope
- **Visibility Boundary:** SFTM monitors HTTPS and TLS telemetry available from integrated server endpoints, reverse proxies, and local application logging.
- **Limitation:** SFTM is not a universal network gateway or passive TAP sensor. It cannot decrypt or inspect unintercepted third-party browser traffic passing through foreign network interfaces.

## 2. In-Memory Behavioral Window Eviction
- **Limitation:** Behavioral time windows (1m, 5m, 15m, 1h, 24h) are maintained in high-speed in-memory ring buffers.
- **Boundary:** In the event of a sudden ungraceful process termination, in-flight behavioral sliding aggregation resets to the persistent SQLite state upon restart.

## 3. Cryptographic Hash Chaining Limitations
- **Honest Security Scope:** Hash chaining provides **Tamper-Evident Forensic Logging**.
- **Limitation:** It is not an immutable distributed blockchain consensus network. If an adversary gains full administrative root access to the underlying SQLite database file, they could mathematically rewrite the entire database and its genesis anchor. Tamper-evidence detects modifications when the trust verification anchor remains protected.

## 4. Passive Observability vs Active Blocking (IPS)
- **Design Decision:** SFTM is designed as a high-fidelity **Security Observability & Detection Engineering Platform**.
- **Limitation:** SFTM does not terminate network connections or inject TCP reset packets in real-time. Automated active containment actions are documented for future integration.
