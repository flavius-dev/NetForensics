-- NetForensics schema, migration 0001 (initial).
--
-- Conventions
--   * Record timestamps (*_at_utc) are ISO-8601 UTC text, e.g. 2026-12-16T14:05:00.123456Z.
--   * Network timestamps (ts_*_ns) are integer nanoseconds since the Unix epoch (UTC),
--     which preserves capture precision and sorts/indexes efficiently. The original
--     timestamp text reported by the source tool is kept in *_original columns.
--   * Identifiers of top-level entities are UUID text; high-volume rows use INTEGER keys.
--   * Packet payloads are NOT stored. Original PCAP/PCAPNG files stay outside the DB.
--   * Foreign keys use the default NO ACTION: referenced rows cannot be deleted silently.

-- ---------------------------------------------------------------------------
-- Cases
-- ---------------------------------------------------------------------------
CREATE TABLE cases (
    case_id         TEXT PRIMARY KEY,
    name            TEXT NOT NULL CHECK (length(trim(name)) > 0),
    description     TEXT,
    analyst         TEXT,
    status          TEXT NOT NULL DEFAULT 'open'
                    CHECK (status IN ('open', 'closed', 'archived')),
    created_at_utc  TEXT NOT NULL,
    updated_at_utc  TEXT NOT NULL
);

-- ---------------------------------------------------------------------------
-- Evidence (metadata only; original files are never modified)
-- ---------------------------------------------------------------------------
CREATE TABLE evidence (
    evidence_id              TEXT PRIMARY KEY,
    case_id                  TEXT NOT NULL REFERENCES cases (case_id),
    original_path            TEXT NOT NULL,
    file_name                TEXT NOT NULL,
    file_size_bytes          INTEGER NOT NULL CHECK (file_size_bytes >= 0),
    file_format              TEXT NOT NULL CHECK (file_format IN ('pcap', 'pcapng')),
    sha256_at_import         TEXT NOT NULL CHECK (length(sha256_at_import) = 64),
    imported_at_utc          TEXT NOT NULL,
    last_verified_at_utc     TEXT,
    last_verification_status TEXT NOT NULL DEFAULT 'unverified'
                             CHECK (last_verification_status IN
                                    ('unverified', 'match', 'mismatch', 'missing', 'error')),
    notes                    TEXT,
    UNIQUE (case_id, sha256_at_import)
);
CREATE INDEX idx_evidence_case ON evidence (case_id);

-- ---------------------------------------------------------------------------
-- Analysis runs (configuration + tool versions => reproducibility)
-- ---------------------------------------------------------------------------
CREATE TABLE analysis_runs (
    run_id              TEXT PRIMARY KEY,
    case_id             TEXT NOT NULL REFERENCES cases (case_id),
    evidence_id         TEXT NOT NULL REFERENCES evidence (evidence_id),
    status              TEXT NOT NULL DEFAULT 'pending'
                        CHECK (status IN ('pending', 'running', 'completed', 'failed', 'cancelled')),
    started_at_utc      TEXT,
    finished_at_utc     TEXT,
    config_json         TEXT NOT NULL DEFAULT '{}',
    tool_versions_json  TEXT NOT NULL DEFAULT '{}',
    sha256_before       TEXT CHECK (sha256_before IS NULL OR length(sha256_before) = 64),
    sha256_after        TEXT CHECK (sha256_after IS NULL OR length(sha256_after) = 64),
    error_message       TEXT
);
CREATE INDEX idx_runs_case ON analysis_runs (case_id);
CREATE INDEX idx_runs_evidence ON analysis_runs (evidence_id);

-- ---------------------------------------------------------------------------
-- Packets (TShark-extracted metadata, referenced by frame number)
-- ---------------------------------------------------------------------------
CREATE TABLE packets (
    packet_id           INTEGER PRIMARY KEY,
    run_id              TEXT NOT NULL REFERENCES analysis_runs (run_id),
    evidence_id         TEXT NOT NULL REFERENCES evidence (evidence_id),
    frame_number        INTEGER NOT NULL CHECK (frame_number > 0),
    ts_ns               INTEGER NOT NULL,
    ts_original         TEXT,
    src_ip              TEXT,
    dst_ip              TEXT,
    src_port            INTEGER CHECK (src_port IS NULL OR src_port BETWEEN 0 AND 65535),
    dst_port            INTEGER CHECK (dst_port IS NULL OR dst_port BETWEEN 0 AND 65535),
    protocol            TEXT,
    frame_length        INTEGER CHECK (frame_length IS NULL OR frame_length >= 0),
    tcp_flags           TEXT,
    info                TEXT,
    UNIQUE (run_id, frame_number)
);
CREATE INDEX idx_packets_evidence_frame ON packets (evidence_id, frame_number);
CREATE INDEX idx_packets_ts ON packets (ts_ns);
CREATE INDEX idx_packets_src_ip ON packets (src_ip);
CREATE INDEX idx_packets_dst_ip ON packets (dst_ip);
CREATE INDEX idx_packets_protocol ON packets (protocol);

-- ---------------------------------------------------------------------------
-- Connections (Zeek conn.log or derived by the native engine)
-- ---------------------------------------------------------------------------
CREATE TABLE connections (
    connection_id       INTEGER PRIMARY KEY,
    run_id              TEXT NOT NULL REFERENCES analysis_runs (run_id),
    evidence_id         TEXT NOT NULL REFERENCES evidence (evidence_id),
    source_engine       TEXT NOT NULL CHECK (source_engine IN ('tshark', 'zeek', 'native')),
    zeek_uid            TEXT,
    ts_start_ns         INTEGER NOT NULL,
    duration_s          REAL CHECK (duration_s IS NULL OR duration_s >= 0),
    src_ip              TEXT,
    src_port            INTEGER CHECK (src_port IS NULL OR src_port BETWEEN 0 AND 65535),
    dst_ip              TEXT,
    dst_port            INTEGER CHECK (dst_port IS NULL OR dst_port BETWEEN 0 AND 65535),
    protocol            TEXT,
    service             TEXT,
    conn_state          TEXT,
    orig_bytes          INTEGER,
    resp_bytes          INTEGER,
    orig_packets        INTEGER,
    resp_packets        INTEGER
);
CREATE INDEX idx_conn_evidence ON connections (evidence_id);
CREATE INDEX idx_conn_ts ON connections (ts_start_ns);
CREATE INDEX idx_conn_src_ip ON connections (src_ip);
CREATE INDEX idx_conn_dst_ip ON connections (dst_ip);
CREATE INDEX idx_conn_protocol ON connections (protocol);
CREATE INDEX idx_conn_zeek_uid ON connections (zeek_uid);

-- ---------------------------------------------------------------------------
-- Normalized events (unified internal event model)
-- ---------------------------------------------------------------------------
CREATE TABLE events (
    event_id            TEXT PRIMARY KEY,
    run_id              TEXT NOT NULL REFERENCES analysis_runs (run_id),
    evidence_id         TEXT NOT NULL REFERENCES evidence (evidence_id),
    event_type          TEXT NOT NULL,
    ts_ns               INTEGER NOT NULL,
    ts_original         TEXT,
    src_ip              TEXT,
    dst_ip              TEXT,
    src_port            INTEGER CHECK (src_port IS NULL OR src_port BETWEEN 0 AND 65535),
    dst_port            INTEGER CHECK (dst_port IS NULL OR dst_port BETWEEN 0 AND 65535),
    protocol            TEXT,
    description         TEXT,
    details_json        TEXT NOT NULL DEFAULT '{}',
    source_engine       TEXT NOT NULL CHECK (source_engine IN ('tshark', 'zeek', 'native')),
    -- Packet reference: NULL when no frame can be honestly attributed.
    frame_number        INTEGER CHECK (frame_number IS NULL OR frame_number > 0),
    connection_id       INTEGER REFERENCES connections (connection_id),
    confidence          REAL CHECK (confidence IS NULL OR confidence BETWEEN 0.0 AND 1.0),
    correlation_method  TEXT NOT NULL DEFAULT 'none'
                        CHECK (correlation_method IN ('none', 'exact', 'strong', 'probabilistic'))
);
CREATE INDEX idx_events_evidence ON events (evidence_id);
CREATE INDEX idx_events_ts ON events (ts_ns);
CREATE INDEX idx_events_type ON events (event_type);
CREATE INDEX idx_events_src_ip ON events (src_ip);
CREATE INDEX idx_events_dst_ip ON events (dst_ip);
CREATE INDEX idx_events_protocol ON events (protocol);

-- ---------------------------------------------------------------------------
-- Findings (detection results; indicators, not verdicts)
-- ---------------------------------------------------------------------------
CREATE TABLE findings (
    finding_id          TEXT PRIMARY KEY,
    case_id             TEXT NOT NULL REFERENCES cases (case_id),
    run_id              TEXT NOT NULL REFERENCES analysis_runs (run_id),
    rule_id             TEXT NOT NULL,
    title               TEXT NOT NULL,
    severity            TEXT NOT NULL
                        CHECK (severity IN ('informational', 'low', 'medium', 'high', 'critical')),
    confidence          REAL NOT NULL CHECK (confidence BETWEEN 0.0 AND 1.0),
    description         TEXT NOT NULL,
    explanation         TEXT NOT NULL,
    limitations         TEXT,
    parameters_json     TEXT NOT NULL DEFAULT '{}',
    ts_first_ns         INTEGER,
    ts_last_ns          INTEGER,
    created_at_utc      TEXT NOT NULL
);
CREATE INDEX idx_findings_case ON findings (case_id);
CREATE INDEX idx_findings_run ON findings (run_id);
CREATE INDEX idx_findings_rule ON findings (rule_id);
CREATE INDEX idx_findings_severity ON findings (severity);

-- Each row links a finding to exactly one supporting record.
CREATE TABLE finding_evidence (
    link_id             INTEGER PRIMARY KEY,
    finding_id          TEXT NOT NULL REFERENCES findings (finding_id),
    event_id            TEXT REFERENCES events (event_id),
    packet_id           INTEGER REFERENCES packets (packet_id),
    connection_id       INTEGER REFERENCES connections (connection_id),
    note                TEXT,
    CHECK ((event_id IS NOT NULL) + (packet_id IS NOT NULL) + (connection_id IS NOT NULL) = 1)
);
CREATE INDEX idx_fe_finding ON finding_evidence (finding_id);

-- ---------------------------------------------------------------------------
-- Audit log (hash-chained; tamper-EVIDENT, not tamper-proof)
-- ---------------------------------------------------------------------------
CREATE TABLE audit_log (
    entry_id            INTEGER PRIMARY KEY AUTOINCREMENT,
    ts_utc              TEXT NOT NULL,
    action              TEXT NOT NULL,
    entity_type         TEXT,
    entity_id           TEXT,
    details_json        TEXT NOT NULL DEFAULT '{}',
    prev_hash           TEXT NOT NULL CHECK (length(prev_hash) = 64),
    entry_hash          TEXT NOT NULL UNIQUE CHECK (length(entry_hash) = 64)
);
CREATE INDEX idx_audit_entity ON audit_log (entity_type, entity_id);

-- Append-only guard. Anyone with direct file access can still drop these
-- triggers; the hash chain is what makes such tampering detectable.
CREATE TRIGGER trg_audit_log_no_update BEFORE UPDATE ON audit_log
BEGIN
    SELECT RAISE(ABORT, 'audit_log is append-only');
END;

CREATE TRIGGER trg_audit_log_no_delete BEFORE DELETE ON audit_log
BEGIN
    SELECT RAISE(ABORT, 'audit_log is append-only');
END;
