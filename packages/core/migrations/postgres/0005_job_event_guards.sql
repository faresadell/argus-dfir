-- Phase 7: database-side guards for the analysis queue, so that the invariants hold even if a client (or a compromised
-- application role) bypasses the Python repository.
--
--  * Every job event is checked against the transition matrix (same as argus_core.models.JOB_TRANSITIONS), serialised under the
--    same advisory lock the repository takes ('argus:jobs').
--  * A job can only become 'succeeded' with a recorded, COMPLETED run whose provenance names that very job.
--  * Role separation. Two NOLOGIN group roles are used when they exist (deploy/postgres/roles.sql creates them):
--      argus_api    may only create a job (queued), request cancellation, and cancel a job that is still queued
--      argus_worker may not create jobs, may not request cancellation, and may not cancel a queued job
--    A session that is a member of BOTH roles can do neither, which is intentional: the roles must not be combined.
--    When neither role exists (development, single-role setups) only the first two rules apply.

CREATE OR REPLACE FUNCTION argus_job_event_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
  prev text;
  is_api boolean := false;
  is_worker boolean := false;
  legal boolean;
BEGIN
  PERFORM pg_advisory_xact_lock(hashtextextended('argus:jobs', 0));
  SELECT state INTO prev FROM analysis_job_events WHERE job_id = NEW.job_id ORDER BY id DESC LIMIT 1;

  legal := CASE
       WHEN prev IS NULL THEN NEW.state = 'queued'
       WHEN prev = 'queued' THEN NEW.state IN ('running', 'cancelled')
       WHEN prev IN ('running', 'heartbeat') THEN NEW.state IN ('heartbeat', 'cancel_requested', 'succeeded', 'failed', 'cancelled', 'queued')
       WHEN prev = 'cancel_requested' THEN NEW.state IN ('cancelled', 'failed', 'succeeded')
       ELSE false END;
  IF NOT legal THEN
    RAISE EXCEPTION 'illegal job transition % -> %', coalesce(prev, '(none)'), NEW.state USING ERRCODE = 'check_violation';
  END IF;

  IF NEW.state = 'succeeded' AND (NEW.run_id IS NULL OR NOT EXISTS (
       SELECT 1 FROM analysis_run_provenance p JOIN analysis_runs r ON r.id = p.run_id
       WHERE p.run_id = NEW.run_id AND p.job_id = NEW.job_id AND r.status = 'completed')) THEN
    RAISE EXCEPTION 'a job can only succeed with a completed run recorded for it' USING ERRCODE = 'check_violation';
  END IF;
  IF NEW.run_id IS NOT NULL AND NOT EXISTS (
       SELECT 1 FROM analysis_run_provenance p WHERE p.run_id = NEW.run_id AND p.job_id = NEW.job_id) THEN
    RAISE EXCEPTION 'job event references a run that belongs to another job' USING ERRCODE = 'check_violation';
  END IF;

  -- pg_has_role() is true for every role when the caller is a superuser, so superusers are not classified as either group.
  IF to_regrole('argus_api') IS NOT NULL AND NOT (SELECT rolsuper FROM pg_roles WHERE rolname = current_user) THEN
    is_api := pg_has_role(current_user, 'argus_api', 'member');
  END IF;
  IF to_regrole('argus_worker') IS NOT NULL AND NOT (SELECT rolsuper FROM pg_roles WHERE rolname = current_user) THEN
    is_worker := pg_has_role(current_user, 'argus_worker', 'member');
  END IF;
  IF is_api AND NOT (
       (prev IS NULL AND NEW.state = 'queued') OR NEW.state = 'cancel_requested' OR (NEW.state = 'cancelled' AND prev = 'queued')) THEN
    RAISE EXCEPTION 'role argus_api may not record job state %', NEW.state USING ERRCODE = 'insufficient_privilege';
  END IF;
  IF is_worker AND (prev IS NULL OR NEW.state = 'cancel_requested' OR (NEW.state = 'cancelled' AND prev = 'queued')) THEN
    RAISE EXCEPTION 'role argus_worker may not record job state % here', NEW.state USING ERRCODE = 'insufficient_privilege';
  END IF;
  RETURN NEW;
END;
$$;

CREATE TRIGGER analysis_job_events_guard BEFORE INSERT ON analysis_job_events
  FOR EACH ROW EXECUTE FUNCTION argus_job_event_guard();
