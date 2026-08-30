"""
Script to generate a comprehensive Microsoft Word (.docx) document containing:
- Complete SFTM Project Architecture & Deep Technical Breakdown
- Detailed Adversary Emulation Scenarios
- Comprehensive Cybersecurity / SOC / Security Engineering Interview Preparation Kit
"""

import docx
from docx.shared import Inches, Pt, RGBColor
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.enum.table import WD_TABLE_ALIGNMENT, WD_ALIGN_VERTICAL
from docx.oxml import OxmlElement, parse_xml
from docx.oxml.ns import nsdecls, qn
import os


def set_cell_background(cell, fill_hex):
    """Set background color for a table cell."""
    tcPr = cell._tc.get_or_add_tcPr()
    shd = parse_xml(f'<w:shd {nsdecls("w")} w:fill="{fill_hex}"/>')
    tcPr.append(shd)


def create_document():
    doc = docx.Document()

    # Set Margins
    for section in doc.sections:
        section.top_margin = Inches(1.0)
        section.bottom_margin = Inches(1.0)
        section.left_margin = Inches(1.0)
        section.right_margin = Inches(1.0)

    # Styles
    title_style = doc.styles['Title']
    title_style.font.name = 'Calibri'
    title_style.font.size = Pt(26)
    title_style.font.bold = True
    title_style.font.color.rgb = RGBColor(15, 23, 42) # Slate 900

    # Title & Header
    p_title = doc.add_paragraph()
    p_title.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run_badge = p_title.add_run("ENTERPRISE CYBERSECURITY ENGINEERING\n")
    run_badge.font.size = Pt(11)
    run_badge.font.bold = True
    run_badge.font.color.rgb = RGBColor(2, 132, 199) # Sky 600

    run_title = p_title.add_run("Secure File Transfer Monitoring (SFTM)\nTechnical Master Guide & Interview Preparation Kit")
    run_title.font.size = Pt(22)
    run_title.font.bold = True
    run_title.font.color.rgb = RGBColor(15, 23, 42)

    p_sub = doc.add_paragraph()
    p_sub.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run_sub = p_sub.add_run("A Complete Blueprint on Threat Detection, Incident Investigation, Purple Team Emulation, and SOC Engineering")
    run_sub.font.size = Pt(12)
    run_sub.font.italic = True
    run_sub.font.color.rgb = RGBColor(100, 116, 139)

    doc.add_paragraph("―" * 45).alignment = WD_ALIGN_PARAGRAPH.CENTER

    # =========================================================================
    # SECTION 1: EXECUTIVE SUMMARY & CORE MISSION
    # =========================================================================
    h1 = doc.add_heading("1. Executive Summary & Project Mission", level=1)
    h1.style.font.color.rgb = RGBColor(15, 23, 42)

    doc.add_paragraph(
        "The Secure File Transfer Monitoring System (SFTM v0.2) is an enterprise-grade cybersecurity platform "
        "engineered to monitor, detect, correlate, and investigate threats targeting sensitive data across file systems "
        "and network transfer protocols (SFTP, FTP, HTTPS). Unlike traditional passive log collectors or static antivirus tools, "
        "SFTM implements stateful sliding-window detection rules, machine learning behavioral baselining (UEBA), "
        "multi-stage kill chain correlation, continuous Purple Team adversary emulation, and a modern SOC Web Dashboard."
    )

    doc.add_paragraph(
        "Core Philosophy — Strict Data Integrity:\n"
        "Every metric, detection alert, and incident dossier displayed in SFTM is mathematically derived from live sensor "
        "telemetry and persisted in the relational database. The platform strictly prohibits mock, placeholder, or hard-coded "
        "security statistics, maintaining a verifiable chain of custody from event ingestion to final forensic report."
    )

    # =========================================================================
    # SECTION 2: 7-LAYER PLATFORM ARCHITECTURE
    # =========================================================================
    h1 = doc.add_heading("2. System Architecture & 7-Layer Defense Pipeline", level=1)
    h1.style.font.color.rgb = RGBColor(15, 23, 42)

    doc.add_paragraph(
        "SFTM processes file operations through a strictly structured, unidirectional 7-layer pipeline:"
    )

    layers = [
        ("Layer 1: Telemetry Sensors", "FileSystemMonitor (watchdog), SFTP/FTP socket listeners, and EncryptionAuditor captures real-time file access, creation, modification, deletion, and protocol handshakes."),
        ("Layer 2: Event Normalization & Bus", "EventNormalizer converts disparate raw logs into a standardized canonical SecurityEvent model and publishes it to an asynchronous in-memory EventBus."),
        ("Layer 3: Sensitive Content DLP", "ContentInspector conducts deep pattern scanning for PCI-DSS payment cards (with Luhn checksum validation), Social Security Numbers (PII), AWS Access Keys, JWTs, and private keys."),
        ("Layer 4: Stateful Detection Engine", "DetectionEngine evaluates stateful sliding time windows against 9 MITRE ATT&CK-aligned rules, accumulating forensic evidence and generating dynamic risk scores (0–100)."),
        ("Layer 5: Machine Learning UEBA", "UebaEngine establishes rolling statistical baselines (mean μ, standard deviation σ) for each entity, detecting volumetric and temporal outliers via Z-score analysis (Z ≥ 3.0)."),
        ("Layer 6: Behavioral Incident Correlation", "IncidentCorrelator stitches multi-stage kill chains (Authentication → Discovery → Collection → Staging → Exfiltration) into unified Incident dossiers with 20-step chronological timelines."),
        ("Layer 7: Persistence & Presentation", "Dual-Engine PostgreSQL / SQLite database with connection pooling, interactive Web SOC Dashboard SPA, SIEM CEF/Syslog forwarder, and automated Markdown/JSON forensic exports.")
    ]

    for title, desc in layers:
        p = doc.add_paragraph()
        r_bold = p.add_run(f"• {title}: ")
        r_bold.bold = True
        r_bold.font.color.rgb = RGBColor(2, 132, 199)
        p.add_run(desc)

    # =========================================================================
    # SECTION 3: THE 9 PRODUCTION DETECTION RULES & MITRE ATT&CK
    # =========================================================================
    h1 = doc.add_heading("3. Production Detection Rules & MITRE ATT&CK Taxonomy", level=1)
    h1.style.font.color.rgb = RGBColor(15, 23, 42)

    doc.add_paragraph(
        "All detection rules are stateful, evidence-accumulating, and tagged with MITRE ATT&CK tactics and techniques:"
    )

    table = doc.add_table(rows=1, cols=5)
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    hdr_cells = table.rows[0].cells
    headers = ["Rule ID", "Rule Name", "MITRE Technique", "Tactic", "Severity"]
    for i, header_text in enumerate(headers):
        hdr_cells[i].text = header_text
        hdr_cells[i].paragraphs[0].runs[0].font.bold = True
        hdr_cells[i].paragraphs[0].runs[0].font.color.rgb = RGBColor(255, 255, 255)
        set_cell_background(hdr_cells[i], "0F172A")

    rules_data = [
        ("SFTM-EXFIL-001", "High-Volume Data Exfiltration", "T1048.003", "Exfiltration", "CRITICAL"),
        ("SFTM-PATH-001", "Restricted Path Access", "T1083", "Discovery", "CRITICAL"),
        ("SFTM-INT-001", "Cryptographic Integrity Failure", "T1565.001", "Impact", "CRITICAL"),
        ("SFTM-AUTH-001", "Brute Force Authentication", "T1110.001", "Credential Access", "HIGH"),
        ("SFTM-TIME-001", "After-Hours Data Movement", "T1078", "Defense Evasion", "HIGH"),
        ("SFTM-INTEL-001", "Threat Intel Malware Artifact", "T1059", "Execution", "CRITICAL"),
        ("SFTM-ENC-001", "Insecure Transport Cipher", "T1040", "Credential Access", "HIGH"),
        ("SFTM-DLP-001", "Sensitive Data & Secrets Exposure", "T1048.003", "Exfiltration", "CRITICAL"),
        ("SFTM-UEBA-001", "Statistical Volumetric Anomaly", "T1048.003", "Exfiltration", "HIGH"),
    ]

    for row_idx, data in enumerate(rules_data):
        row_cells = table.add_row().cells
        bg_color = "F8FAFC" if row_idx % 2 == 0 else "FFFFFF"
        for col_idx, text in enumerate(data):
            row_cells[col_idx].text = text
            set_cell_background(row_cells[col_idx], bg_color)
            if col_idx == 4:
                run = row_cells[col_idx].paragraphs[0].runs[0]
                run.font.bold = True
                run.font.color.rgb = RGBColor(239, 68, 68) if text == "CRITICAL" else RGBColor(249, 115, 22)

    doc.add_paragraph()

    # =========================================================================
    # SECTION 4: PURPLE TEAM ADVERSARY EMULATION SCENARIOS
    # =========================================================================
    h1 = doc.add_heading("4. Purple Team Adversary Emulation Engine (8 Scenarios)", level=1)
    h1.style.font.color.rgb = RGBColor(15, 23, 42)

    doc.add_paragraph(
        "SFTM contains a built-in automated Purple Team validation engine that executes realistic adversary attacks "
        "within isolated sandboxes to empirically validate detection capabilities and calculate empirical coverage:"
    )

    scenarios = [
        ("PURPLE-001: Sensitive File & Credential Discovery (T1083)", 
         "Simulates adversary executing directory discovery targeting secrets (.env, id_rsa, shadow). Verifies rule SFTM-PATH-001 triggers with full forensic file path evidence."),
        ("PURPLE-002: Brute Force Authentication Burst (T1110.001)", 
         "Simulates rapid automated password guessing exceeding threshold (5 failed attempts within 60s). Verifies rule SFTM-AUTH-001 identifies attacking IP."),
        ("PURPLE-003: High-Volume Mass Exfiltration (T1048.003)", 
         "Simulates rapid transfer of large archives (>50 MB in 60s). Verifies stateful volume accumulator triggers SFTM-EXFIL-001."),
        ("PURPLE-004: Cryptographic File Tampering (T1565.001)", 
         "Simulates unauthorized modification of critical system scripts, altering SHA-256 hash. Verifies integrity checker produces SFTM-INT-001 detection."),
        ("PURPLE-005: Threat Intel Tool Access (T1059)", 
         "Simulates execution or drop of known offensive binaries (mimikatz.exe, nc.exe). Verifies SFTM-INTEL-001 alert generation."),
        ("PURPLE-006: After-Hours Data Movement Anomaly (T1078)", 
         "Simulates file transfer during non-business hours (02:00–05:00 UTC). Verifies temporal anomaly rule SFTM-TIME-001."),
        ("PURPLE-007: Insecure Protocol & Cipher Violation (T1040)", 
         "Simulates cleartext FTP and null cipher connections exposing passwords. Verifies encryption auditor triggers SFTM-ENC-001."),
        ("PURPLE-008: Multi-Stage Recon-to-Exfil Kill Chain", 
         "Simulates complex multi-stage attack: Authentication → Sensitive Discovery (.env) → Document Collection → Zip Staging (7z.exe) → Cloud Exfiltration. Verifies IncidentCorrelator generates a unified Incident dossier with 20-step chronological timeline.")
    ]

    for title, details in scenarios:
        p = doc.add_paragraph()
        r = p.add_run(f"🟣 {title}\n")
        r.bold = True
        r.font.color.rgb = RGBColor(147, 51, 234) # Purple 600
        p.add_run(f"Technical Implementation: {details}")

    # =========================================================================
    # SECTION 5: INTERVIEW PREPARATION MASTER KIT
    # =========================================================================
    h1 = doc.add_heading("5. Cybersecurity & SOC Interview Preparation Master Kit", level=1)
    h1.style.font.color.rgb = RGBColor(15, 23, 42)

    doc.add_paragraph(
        "Use this section to confidently explain SFTM in technical interviews for roles such as "
        "SOC Analyst, Detection Engineer, Cybersecurity Engineer, and Security Architect."
    )

    doc.add_heading("A. Project Elevator Pitch (Resume & Introduction)", level=2)
    doc.add_paragraph(
        "When an interviewer asks: 'Tell me about a complex project you built recently':\n\n"
        "\"I engineered SFTM (Secure File Transfer Monitor), an enterprise threat detection and behavioral incident "
        "correlation platform. I designed it to solve a major gap in file security: detecting stealthy multi-stage "
        "exfiltration, ransomware tampering, and credential discovery across protocols like SFTP, FTP, and HTTPS.\n\n"
        "Architecturally, I implemented a 7-layer pipeline that standardizes raw sensor logs into a canonical SecurityEvent "
        "schema, evaluates events using stateful sliding time windows against MITRE ATT&CK rules, and applies machine learning "
        "Z-score baselining (UEBA) to detect low-and-slow exfiltration. To eliminate alert fatigue, I built a Behavioral Incident "
        "Correlator that stitches multi-stage attacks into chronological timelines. Additionally, I built an automated Purple Team "
        "adversary emulation suite to continuously validate detection coverage, a dual-engine PostgreSQL/SQLite backend, and an "
        "interactive Web SOC Dashboard.\""
    )

    doc.add_heading("B. Top 25 Technical Interview Questions & Answers", level=2)

    qa_list = [
        ("Q1: How do you differentiate between an Alert and an Incident?",
         "An Alert is a discrete, point-in-time notification indicating a single rule condition was met (e.g. '.env file accessed'). An Incident is a correlated collection of related security events and alerts that together tell a complete attack story across multiple tactics (e.g. Initial Login + .env Read + Zip Creation + 120MB Upload). SFTM uses the IncidentCorrelator to aggregate alerts into high-fidelity incidents, reducing SOC alert fatigue."),
        
        ("Q2: How does SFTM solve the problem of alert fatigue in a SOC?",
         "Alert fatigue occurs when analysts are flooded with thousands of disconnected alerts. SFTM solves this through: (1) Dynamic Risk Scoring (0–100) prioritizing critical threats, (2) Stateful sliding time-window thresholds rather than noisy single-event triggers, (3) Automated incident correlation combining multi-stage actions into a single dossier with a chronological timeline, and (4) Machine Learning UEBA baselining reducing false positives from legitimate bulk jobs."),

        ("Q3: What is the difference between heuristic threshold rules and Machine Learning UEBA?",
         "Heuristic threshold rules rely on static numbers (e.g. flag transfers >50 MB). While effective for obvious bursts, they fail against stealthy 'low-and-slow' exfiltration (e.g. 5 MB every 10 minutes) and cause false positives on scheduled enterprise backup jobs. UEBA (User & Entity Behavior Analytics) calculates rolling historical statistical baselines (mean μ and standard deviation σ) for each entity. It evaluates the Z-score: Z = (X - μ) / σ. If an action deviates by Z ≥ 3.0, it is flagged with mathematical confidence regardless of arbitrary static numbers."),

        ("Q4: How does SFTM handle Data Loss Prevention (DLP)?",
         "The ContentInspector module scans files and text streams before/during transfer for sensitive patterns: (1) PCI-DSS credit card numbers validated via the Luhn checksum algorithm to avoid false positives, (2) US Social Security Numbers (SSN), (3) Cloud secrets like AWS Access Key IDs (AKIA...), (4) JSON Web Tokens (JWT), and (5) Cryptographic private keys (-----BEGIN RSA PRIVATE KEY-----). Violations trigger rule SFTM-DLP-001."),

        ("Q5: What is Purple Teaming and how is it implemented in your tool?",
         "Purple Teaming bridges Red Team (offensive attack simulation) and Blue Team (defensive detection). Rather than assuming detection rules work, SFTM's PurpleRunner executes 8 controlled adversary attack scenarios in isolated sandboxes. It records observed detections vs expected rules and computes empirical Detection Validation Coverage: Coverage % = (Detected Scenarios / Total Scenarios) * 100."),

        ("Q6: How did you design the database architecture for scalability?",
         "I built a Dual-Engine Database Architecture supporting both SQLite (for zero-dependency local testing) and PostgreSQL (for high-concurrency enterprise deployments). The PostgreSQL adapter uses threaded connection pooling (psycopg2.pool.ThreadedConnectionPool), automatic '?' to '%s' query parameter translation, and 20+ B-Tree indexes on timestamps, usernames, severities, and cryptographic hash fields for sub-millisecond query performance."),

        ("Q7: How does SFTM prevent state loss during system crashes or server restarts?",
         "The StateStore module periodically snapshots in-flight sliding-window detection buffers and active incident correlation trees to the database (engine_state_checkpoints table). Upon startup, SFTM reloads unexpired checkpoints (within correlation window), ensuring multi-stage attack chains spanning across server reboots are never lost."),

        ("Q8: How does SFTM integrate with enterprise SIEM platforms like Splunk or Microsoft Sentinel?",
         "The SiemForwarder module converts canonical SecurityEvents, Detections, and Incidents into ArcSight/Splunk Common Event Format (CEF) and RFC 5424 standard Syslog. It streams events over UDP or TCP to enterprise SIEM collectors for centralized aggregation and compliance auditing."),

        ("Q9: What is the Luhn algorithm and why is it essential for DLP?",
         "The Luhn algorithm (mod 10 formula) verifies the mathematical checksum of credit card numbers. Simple regex matches on 16 digits produce severe false positives on part numbers, order IDs, or phone numbers. Validating Luhn checksum ensures only real payment card numbers trigger PCI compliance alerts."),

        ("Q10: What MITRE ATT&CK tactics does SFTM cover?",
         "SFTM covers 7 core tactics: Discovery (T1083), Credential Access (T1110.001, T1040), Execution (T1059), Defense Evasion (T1078), Collection (T1560.001), Exfiltration (T1048.003, T1041), and Impact (T1565.001). The MitreMatrix evaluator automatically calculates tactical coverage percentages and highlights gaps."),

        ("Q11: How does SFTM prevent duplicate alert spam and enforce incident suppression?",
         "SFTM implements a DeduplicationEngine that computes a deterministic SHA-256 fingerprint: H = SHA256(rule_id || user || source_ip || resource || time_bucket). It enforces a configurable cooldown window (e.g. 10 minutes). The first detection creates a NEW incident, while recurring detections within the cooldown update the existing incident (incrementing event_count, detection_count, updating last_seen and risk_score) without generating duplicate SOC tickets."),

        ("Q12: How does SFTM collect real SFTP telemetry rather than using synthetic test mocks?",
         "SFTM features an embedded Paramiko SSH/SFTP socket listener (SFTPListener) that binds to a local port (e.g. 127.0.0.1:2222). It handles real authentication handshakes (logging LOGIN_SUCCESS and LOGIN_FAILURE), intercepts file uploads/downloads via a custom SFTPHandle proxy, tracks bytes transferred over the socket, computes cryptographic SHA-256 hashes on the fly, and normalizes telemetry into canonical SecurityEvents on the EventBus."),

        ("Q13: How does SFTM guarantee tamper-evident forensic audit integrity?",
         "SFTM implements ForensicAuditChain, a cryptographic hash chain where each SecurityEvent block incorporates the SHA-256 digest of the preceding event: H_n = SHA256(H_{n-1} || EventID_n || Timestamp_n || CanonicalPayload_n). Any attempt by an adversary to modify historical database records or delete rows breaks the mathematical chain link, which is immediately flagged during audit verification."),

        ("Q14: How does SFTM's Threat Hunting & Investigation Query Engine work?",
         "The ThreatHuntingEngine allows SOC analysts to query raw events, alerts, and incidents across any dimension (username, source_ip, protocol, process, hash, file path, or severity). It includes a TimelineHunting reconstructor that extracts chronological event progression, calculates session dwell times, identifies MITRE attack tactic progressions, and generates forensic Markdown reports for incident responders."),

        ("Q15: How does the Adversary Emulation Lab (Phase 22) prevent detection regressions?",
         "The AdversaryEmulationLab executes 8 distinct, repeatable adversary attack scenarios (SCN-001 through SCN-008) spanning bulk exfiltration, restricted path access, file tampering, brute force, archive staging, after-hours data movement, and weak TLS connections. It validates that every scenario generates real telemetry, trips the expected detection rule, correlates into an incident, and produces an empirical MITRE ATT&CK coverage matrix dynamically."),

        ("Q16: How does SFTM track collector health and prevent silent telemetry loss (Phase 23)?",
         "The TelemetryHealthMonitor tracks individual collector heartbeats (HEALTHY, DEGRADED, UNHEALTHY, OFFLINE) and computes inter-stage pipeline event loss across 5 stages: Ingest -> Normalize -> Persist -> Detect -> Correlate. It computes exact event counts and verifies that the pipeline loss rate is 0.0%, preventing silent blind spots."),

        ("Q17: How does SFTM handle sudden ingestion spikes and high backpressure (Phase 23)?",
         "The ResilientEventQueue implements a bounded in-memory queue (capacity: 1,000 events) with real-time backpressure telemetry. If ingestion bursts exceed worker capacity, excess events are logged and dropped gracefully rather than causing memory leaks or worker crashes. Peak queue depth, processing rates (EPS), and latency (ms) are continuously measured."),

        ("Q18: What is the 'Poison Pill' pattern in event streaming and how does SFTM defend against it?",
         "A poison pill is a malformed, corrupt, or hostile event payload designed to cause unhandled exceptions and crash ingestion worker threads. SFTM isolates schema validation in a try-catch block: any unparseable event payload is automatically redirected to a DeadLetterStore with diagnostic exception metadata, while the worker thread immediately proceeds to process legitimate events without interruption."),

        ("Q19: How does SFTM handle database locks during concurrent high-volume writes?",
         "When SQLite encounters write contention, it throws 'database is locked'. SFTM's resilient execution engine wraps persistence calls in an exponential backoff retry loop (10ms -> 20ms -> 40ms) up to 3 attempts, ensuring transient database locks do not cause dropped alerts or lost telemetry."),

        ("Q20: How does SFTM protect its own detection rules and configuration from insider tampering?",
         "The ArtifactIntegrityGuard computes baseline SHA-256 cryptographic hashes of critical codebase files (core/rules_catalog.py, config.py, core/detection_engine.py). If an insider or malware modifies detection thresholds or adds bypass exceptions, continuous integrity verification detects the SHA-256 baseline divergence and emits a critical SECURITY ALERT."),

        ("Q21: How did you benchmark pipeline throughput and latency in SFTM (Phase 24)?",
         "I built a BenchmarkRunner and ControlledEventGenerator that generates calibrated event streams across 4 workload types (Filesystem Burst, Transfer Bulk, Detection Heavy, Mixed). Using high-resolution timers and psutil, it measures throughput (EPS), latency distributions (P50, P90, P95, P99, Max in ms), detection engine overhead, SQLite write latency, and CPU/memory growth."),

        ("Q22: How does SFTM detect performance regressions between software releases?",
         "The BenchmarkRunner exports baseline performance snapshots to JSON (containing P95 latencies and throughput metrics). During CI/CD or before deployment, the benchmark re-runs and computes percentage delta against the baseline: Δ = ((P95_curr - P95_base) / P95_base) * 100. If processing latency increases by >50%, it automatically flags a REGRESSION_DETECTED error."),

        ("Q23: What did your stress testing reveal about SQLite vs PostgreSQL limits?",
         "Empirical benchmarking demonstrated that SQLite comfortably sustains up to 250–500 EPS with sub-10ms write latency for moderate workloads. However, at >1,000 EPS with concurrent threads, SQLite encounters database lock contention. For enterprise environments requiring >1,000 EPS or multi-node clustering, SFTM seamlessly shifts to its PostgreSQL backend with threaded connection pooling."),

        ("Q24: Walk me through SFTM's 10-Step Master Purple Team Defense Lifecycle (Phase 25).",
         "The 10-step lifecycle validates the entire defense chain: (1) System startup, (2) Collector health & loss tracking (0.00% loss), (3) Legitimate baseline (0 False Positives), (4) Multi-stage controlled adversary attack execution, (5) Real telemetry normalization into SecurityEvent schema, (6) Real-time MITRE ATT&CK detection evaluation, (7) Stateful behavioral incident correlation & risk scoring, (8) SOC threat hunting & chronological timeline investigation, (9) Tamper-evident cryptographic hash chain verification, and (10) Empirical Purple Team detection validation (100% coverage) with gap analysis."),

        ("Q25: What is Detection Gap Analysis and why is it superior to static coverage claims?",
         "Static spreadsheets claiming '100% MITRE coverage' are deceptive because rules often fail when real telemetry syntax changes. SFTM's DetectionGapReport runs live adversary scenarios, checks if expected rules and incidents actually fired, and if a rule fails, records the scenario ID, root cause, and remediation steps as an OPEN_GAP until resolved."),

        ("Q26: What was the purpose of your Reality Audit (Phase 26) and what did it reveal?",
         "The Reality Audit compared roadmap claims against actual source code and automated test evidence. It established an honest status for every component (🟢 Implemented, 🟡 Partial, 🔴 Not Implemented), eliminated mock metrics from production dashboards, and created docs/IMPLEMENTATION_STATUS.md as the empirical truth of the project."),

        ("Q27: How is SFTM hardened for production-grade reliability (Phase 27)?",
         "Phase 27 introduced strict event validation with automated quarantine, unique event IDs (evt_...), SHA-256 event fingerprinting for duplicate detection/idempotency, exponential backoff retries for database write locks, startup configuration validation with graceful shutdown handlers, and separated log streams (application, security_events, errors, audit)."),

        ("Q28: What were the key findings of your independent security review (Phase 28)?",
         "The security review (docs/CODE_REVIEW.md & docs/DETECTION_REVIEW.md) identified and resolved three key architectural risks: Paramiko SSH thread channel contention during SFTP handshake, SQLite write contention under high EPS bursts, and worker thread crash vulnerability from unhandled malformed JSON (mitigated via DeadLetterStore)."),

        ("Q29: What is the CERT-001 End-to-End Security Certification (Phase 29)?",
         "CERT-001 is a formal 10-stage automated certification executed from a clean environment. It validates the full defense lifecycle: clean startup -> collector health (0.00% loss) -> legitimate baseline (0 FP) -> multi-stage adversary attack -> normalization -> detection -> incident correlation -> SOC hunting -> cryptographic hash verification -> Markdown certification report generation with 100% pass rate."),

        ("Q30: How is SFTM packaged for reproducible container deployment (Phase 30)?",
         "SFTM includes a multi-stage production Dockerfile, docker-compose.yml supporting both SQLite standalone and PostgreSQL enterprise clustering, automated health check probes (scripts/health_check.py), and cross-platform setup scripts (setup.sh / setup.bat) with complete docs/DEPLOYMENT.md instructions."),

        ("Q31: How do you enforce continuous detection regression testing (Phase 31)?",
         "SFTM enforces formal Detection Engineering Contracts for all 12 MITRE ATT&CK rules (docs/DETECTION_CATALOG.md). Every rule is governed by positive, negative, and boundary tests in the automated regression harness, ensuring feature changes never silently degrade detection precision."),

        ("Q32: How do you present SFTM as a complete, defensible security engineering portfolio project (Phase 32)?",
         "SFTM is packaged with comprehensive technical documentation (Architecture, Threat Model, Implementation Status, Detection Catalog, Performance Benchmarks, Certification Reports), 48 passing automated test suites, an interactive SOC web/CLI dashboard, and a reproducible 10-step purple-team demonstration environment with zero fake data.")
    ]

    for q, a in qa_list:
        p = doc.add_paragraph()
        rq = p.add_run(f"{q}\n")
        rq.bold = True
        rq.font.color.rgb = RGBColor(15, 23, 42)
        ra = p.add_run(f"Answer: {a}")
        ra.font.color.rgb = RGBColor(51, 65, 85)

    # Save document
    output_path = r"c:\Users\gunna\OneDrive\Documents\Secure-file-transfer-monitor-main\SFTM_Technical_Guide_and_Interview_Prep.docx"
    doc.save(output_path)
    print(f"[+] Successfully generated Word document at: {output_path}")


if __name__ == "__main__":
    create_document()
