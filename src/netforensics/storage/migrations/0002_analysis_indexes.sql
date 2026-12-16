-- Indexes needed once connections are stored: deleting a run's connections makes
-- SQLite check every foreign key that points at them.
CREATE INDEX idx_events_connection ON events (connection_id);
CREATE INDEX idx_conn_run ON connections (run_id, ts_start_ns);
CREATE INDEX idx_fe_event ON finding_evidence (event_id);
CREATE INDEX idx_fe_packet ON finding_evidence (packet_id);
CREATE INDEX idx_fe_connection ON finding_evidence (connection_id);
