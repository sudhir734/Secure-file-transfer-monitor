-- ============================================================================
-- SFTM (Secure File Transfer Monitoring System) — PostgreSQL Schema Initialization
-- Version: 0.2
-- Compatible with PostgreSQL 13, 14, 15, 16+
-- ============================================================================

CREATE EXTENSION IF NOT EXISTS "uuid-ossp";

-- ----------------------------------------------------------------------------
-- Table 1: File Transfers Telemetry
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS transfers (
    id BIGSERIAL PRIMARY KEY,
    timestamp TIMESTAMPTZ NOT NULL,
    protocol VARCHAR(32) NOT NULL,
    source_ip VARCHAR(64) NOT NULL,
    destination_ip VARCHAR(64) NOT NULL,
    username VARCHAR(128) NOT NULL,
    filename VARCHAR(512) NOT NULL,
    filepath TEXT NOT NULL,
    file_size BIGINT DEFAULT 0,
    direction VARCHAR(16) NOT NULL,
    status VARCHAR(32) NOT NULL,
    encryption_status VARCHAR(64),
    hash_before VARCHAR(128),
    hash_after VARCHAR(128),
    process_name VARCHAR(128),
    session_id VARCHAR(128),
    created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_transfers_timestamp ON transfers(timestamp);
CREATE INDEX IF NOT EXISTS idx_transfers_user ON transfers(username);
CREATE INDEX IF NOT EXISTS idx_transfers_protocol ON transfers(protocol);
CREATE INDEX IF NOT EXISTS idx_transfers_status ON transfers(status);
CREATE INDEX IF NOT EXISTS idx_transfers_source_ip ON transfers(source_ip);

-- ----------------------------------------------------------------------------
-- Table 2: Alerts Log & Acknowledgment
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS alerts (
    id BIGSERIAL PRIMARY KEY,
    timestamp TIMESTAMPTZ NOT NULL,
    severity VARCHAR(32) NOT NULL,
    category VARCHAR(64) NOT NULL,
    message TEXT NOT NULL,
    source_ip VARCHAR(64),
    destination_ip VARCHAR(64),
    username VARCHAR(128),
    filename VARCHAR(512),
    protocol VARCHAR(32),
    rule_name VARCHAR(128),
    acknowledged BOOLEAN DEFAULT FALSE,
    acknowledged_by VARCHAR(128),
    acknowledged_at TIMESTAMPTZ,
    details_json TEXT,
    created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_alerts_timestamp ON alerts(timestamp);
CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);
CREATE INDEX IF NOT EXISTS idx_alerts_acknowledged ON alerts(acknowledged);
CREATE INDEX IF NOT EXISTS idx_alerts_category ON alerts(category);
CREATE INDEX IF NOT EXISTS idx_alerts_user ON alerts(username);

-- ----------------------------------------------------------------------------
-- Table 3: Canonical Security Events (Phase 1 Telemetry Architecture)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS security_events (
    id BIGSERIAL PRIMARY KEY,
    event_id VARCHAR(64) UNIQUE NOT NULL,
    timestamp TIMESTAMPTZ NOT NULL,
    event_type VARCHAR(64) NOT NULL,
    source VARCHAR(64) NOT NULL,
    action VARCHAR(64) NOT NULL,
    username VARCHAR(128),
    process_name VARCHAR(128),
    process_path TEXT,
    source_ip VARCHAR(64),
    destination_ip VARCHAR(64),
    source_port INTEGER,
    destination_port INTEGER,
    protocol VARCHAR(32),
    filename VARCHAR(512),
    filepath TEXT,
    file_size BIGINT,
    hash_before VARCHAR(128),
    hash_after VARCHAR(128),
    status VARCHAR(32),
    result VARCHAR(32),
    severity VARCHAR(32) DEFAULT 'medium',
    risk_score INTEGER DEFAULT 0,
    metadata_json TEXT,
    created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_sec_events_timestamp ON security_events(timestamp);
CREATE INDEX IF NOT EXISTS idx_sec_events_type ON security_events(event_type);
CREATE INDEX IF NOT EXISTS idx_sec_events_source ON security_events(source);
CREATE INDEX IF NOT EXISTS idx_sec_events_user ON security_events(username);
CREATE INDEX IF NOT EXISTS idx_sec_events_src_ip ON security_events(source_ip);
CREATE INDEX IF NOT EXISTS idx_sec_events_hash_after ON security_events(hash_after);
CREATE INDEX IF NOT EXISTS idx_sec_events_severity ON security_events(severity);

-- ----------------------------------------------------------------------------
-- Table 4: State-Evaluated Detections (Phase 2 Detection Engineering)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS detections (
    id BIGSERIAL PRIMARY KEY,
    detection_id VARCHAR(64) UNIQUE NOT NULL,
    rule_id VARCHAR(64) NOT NULL,
    rule_name VARCHAR(128) NOT NULL,
    timestamp TIMESTAMPTZ NOT NULL,
    severity VARCHAR(32) NOT NULL,
    category VARCHAR(64) NOT NULL,
    risk_score INTEGER NOT NULL,
    mitre_tactic VARCHAR(64),
    mitre_technique VARCHAR(64),
    message TEXT NOT NULL,
    response_action VARCHAR(64) DEFAULT 'ALERT',
    evidence_json TEXT,
    metadata_json TEXT,
    acknowledged BOOLEAN DEFAULT FALSE,
    acknowledged_by VARCHAR(128),
    acknowledged_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_detections_timestamp ON detections(timestamp);
CREATE INDEX IF NOT EXISTS idx_detections_rule_id ON detections(rule_id);
CREATE INDEX IF NOT EXISTS idx_detections_severity ON detections(severity);
CREATE INDEX IF NOT EXISTS idx_detections_mitre_technique ON detections(mitre_technique);
CREATE INDEX IF NOT EXISTS idx_detections_mitre_tactic ON detections(mitre_tactic);

-- ----------------------------------------------------------------------------
-- Table 5: Purple Team Adversary Emulation Audits (Phase 5 Validation Engine)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS purple_exercises (
    id BIGSERIAL PRIMARY KEY,
    timestamp TIMESTAMPTZ NOT NULL,
    scenario_id VARCHAR(64) NOT NULL,
    scenario_name VARCHAR(128) NOT NULL,
    mitre_tactic VARCHAR(64) NOT NULL,
    mitre_technique VARCHAR(64) NOT NULL,
    expected_rule_id VARCHAR(64) NOT NULL,
    expected_detections INTEGER DEFAULT 1,
    observed_detections INTEGER DEFAULT 0,
    detected BOOLEAN DEFAULT FALSE,
    alert_severity VARCHAR(32),
    mitre_mapped BOOLEAN DEFAULT FALSE,
    evidence_complete BOOLEAN DEFAULT FALSE,
    result VARCHAR(32) NOT NULL,
    details_json TEXT,
    created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_purple_exercises_timestamp ON purple_exercises(timestamp);
CREATE INDEX IF NOT EXISTS idx_purple_exercises_scenario_id ON purple_exercises(scenario_id);
CREATE INDEX IF NOT EXISTS idx_purple_exercises_result ON purple_exercises(result);

-- ----------------------------------------------------------------------------
-- Table 6: Correlated Security Incidents (Phase 3 & 7 Incident Timeline)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS incidents (
    id BIGSERIAL PRIMARY KEY,
    incident_id VARCHAR(64) UNIQUE NOT NULL,
    title TEXT NOT NULL,
    timestamp_start TIMESTAMPTZ NOT NULL,
    timestamp_end TIMESTAMPTZ NOT NULL,
    severity VARCHAR(32) NOT NULL,
    status VARCHAR(32) DEFAULT 'open',
    risk_score INTEGER DEFAULT 75,
    primary_user VARCHAR(128),
    primary_source_ip VARCHAR(64),
    primary_destination_ip VARCHAR(64),
    detection_rules_json TEXT,
    mitre_tactics_json TEXT,
    mitre_techniques_json TEXT,
    evidence_json TEXT,
    timeline_json TEXT,
    analyst_notes TEXT,
    conclusion TEXT,
    metadata_json TEXT,
    created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_incidents_timestamp_start ON incidents(timestamp_start);
CREATE INDEX IF NOT EXISTS idx_incidents_severity ON incidents(severity);
CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents(status);
CREATE INDEX IF NOT EXISTS idx_incidents_primary_user ON incidents(primary_user);
CREATE INDEX IF NOT EXISTS idx_incidents_incident_id ON incidents(incident_id);
