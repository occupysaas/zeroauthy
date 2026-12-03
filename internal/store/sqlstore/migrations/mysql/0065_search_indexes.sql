-- Indexes for the background sweeps: unfinished protection receipts by
-- reservation time, and finished Actions jobs by age (MySQL has no partial
-- indexes).
CREATE INDEX protection_receipts_sweep ON protection_receipts (completed, reserved_at);
CREATE INDEX action_jobs_purge ON action_jobs (updated_at);
