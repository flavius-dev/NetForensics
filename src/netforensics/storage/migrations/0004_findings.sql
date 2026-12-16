-- What a finding is about, and how much evidence supports it.
ALTER TABLE findings ADD COLUMN evidence_id TEXT REFERENCES evidence (evidence_id);
ALTER TABLE findings ADD COLUMN rule_version TEXT;
ALTER TABLE findings ADD COLUMN evidence_total INTEGER NOT NULL DEFAULT 0;
ALTER TABLE findings ADD COLUMN src_ip TEXT;
ALTER TABLE findings ADD COLUMN dst_ip TEXT;
ALTER TABLE findings ADD COLUMN protocol TEXT;
CREATE INDEX idx_findings_evidence ON findings (evidence_id);
-- Finding the connections that share endpoints.
CREATE INDEX idx_conn_endpoints ON connections (run_id, src_ip, src_port, dst_ip, dst_port);

-- The last detection pass over each evidence item, so that "no findings" can be
-- told apart from "not examined".
CREATE TABLE detection_runs (
    evidence_id         TEXT PRIMARY KEY REFERENCES evidence (evidence_id),
    tshark_run_id       TEXT REFERENCES analysis_runs (run_id),
    zeek_run_id         TEXT REFERENCES analysis_runs (run_id),
    thresholds_json     TEXT NOT NULL,
    finished_at_utc     TEXT NOT NULL
);
