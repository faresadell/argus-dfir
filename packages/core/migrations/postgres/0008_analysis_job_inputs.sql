-- 0008 (Phase 12): the input of a job that works on ONE PARTITION of a disk image. A job stays an immutable request (analysis_jobs keeps its
-- columns, triggers, grants and history); this append-only side table binds the job to the `disk_partition` artifact it was submitted for.
-- Existing jobs have no row here (they are whole-evidence jobs, which is exactly what they always were).
-- Case isolation is enforced by the database as well as by the repository: the input row must carry the job's case and evidence item
-- (composite FK on analysis_jobs) and the artifact must live in that same case and evidence item (composite FK on artifacts); a trigger
-- refuses an artifact that is not of type `disk_partition`.
ALTER TABLE artifacts     ADD CONSTRAINT artifacts_id_case_evidence_uniq     UNIQUE (id, case_id, evidence_id);
ALTER TABLE analysis_jobs ADD CONSTRAINT analysis_jobs_id_case_evidence_uniq UNIQUE (id, case_id, evidence_id);

CREATE TABLE analysis_job_inputs (
  job_id                text PRIMARY KEY,
  case_id               text NOT NULL,
  evidence_id           text NOT NULL,
  partition_artifact_id text NOT NULL CHECK (length(partition_artifact_id) BETWEEN 1 AND 128),
  FOREIGN KEY (job_id, case_id, evidence_id) REFERENCES analysis_jobs (id, case_id, evidence_id),
  FOREIGN KEY (partition_artifact_id, case_id, evidence_id) REFERENCES artifacts (id, case_id, evidence_id)
);
CREATE INDEX analysis_job_inputs_partition ON analysis_job_inputs (partition_artifact_id);

CREATE FUNCTION argus_job_input_is_partition() RETURNS trigger AS $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM artifacts a WHERE a.id = NEW.partition_artifact_id AND a.type = 'disk_partition') THEN
    RAISE EXCEPTION 'job input % is not a disk_partition artifact', NEW.partition_artifact_id USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;
CREATE TRIGGER analysis_job_inputs_type BEFORE INSERT ON analysis_job_inputs
  FOR EACH ROW EXECUTE FUNCTION argus_job_input_is_partition();
CREATE TRIGGER analysis_job_inputs_append_only BEFORE UPDATE OR DELETE ON analysis_job_inputs
  FOR EACH ROW EXECUTE FUNCTION argus_reject_mutation();
CREATE TRIGGER analysis_job_inputs_no_truncate BEFORE TRUNCATE ON analysis_job_inputs
  FOR EACH STATEMENT EXECUTE FUNCTION argus_reject_mutation();
