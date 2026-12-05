-- 0009 (Phase 13): a job whose adapter runs a SECOND, independent execution to cross-check the first (fls long format against the body format)
-- keeps the raw bytes of that second execution too, as stream `stdout_crosscheck` of the same run. Only the allowed set of stream names grows;
-- no existing row changes and the table stays append-only (its triggers are untouched). Existing runs have no such row.
ALTER TABLE run_raw_outputs DROP CONSTRAINT run_raw_outputs_stream_check;
ALTER TABLE run_raw_outputs ADD CONSTRAINT run_raw_outputs_stream_check CHECK (stream IN ('stdout', 'stderr', 'stdout_crosscheck'));
