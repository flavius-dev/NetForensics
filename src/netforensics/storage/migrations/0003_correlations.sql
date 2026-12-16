-- Links between what TShark observed in a frame and what Zeek summarized.
-- Derived data: recomputed from two runs, which it never modifies. No row means
-- no match ("none").
CREATE TABLE correlations (
    correlation_id      INTEGER PRIMARY KEY,
    evidence_id         TEXT NOT NULL REFERENCES evidence (evidence_id),
    tshark_run_id       TEXT NOT NULL REFERENCES analysis_runs (run_id),
    zeek_run_id         TEXT NOT NULL REFERENCES analysis_runs (run_id),
    tshark_event_id     TEXT NOT NULL REFERENCES events (event_id),
    zeek_event_id       TEXT REFERENCES events (event_id),
    connection_id       INTEGER REFERENCES connections (connection_id),
    method              TEXT NOT NULL CHECK (method IN ('exact', 'strong', 'probabilistic')),
    criteria            TEXT NOT NULL,
    delta_ns            INTEGER NOT NULL,
    candidates          INTEGER NOT NULL CHECK (candidates >= 1),
    CHECK ((zeek_event_id IS NOT NULL) + (connection_id IS NOT NULL) = 1)
);
CREATE INDEX idx_corr_evidence ON correlations (evidence_id);
CREATE INDEX idx_corr_tshark ON correlations (tshark_event_id);
CREATE INDEX idx_corr_zeek ON correlations (zeek_event_id);
CREATE INDEX idx_corr_connection ON correlations (connection_id);

-- Chronological reading of one run.
CREATE INDEX idx_events_run_ts ON events (run_id, ts_ns);
