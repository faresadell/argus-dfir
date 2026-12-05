-- Phase 9: a relationship without a supporting artifact is rejected BY THE DATABASE (it was enforced only in the repository code).
--
-- The check is a DEFERRED constraint trigger: a relationship row and its relationship_support rows are inserted in one transaction
-- (support after the relationship), so the rule is evaluated at COMMIT. relationship_support is append-only (migration 0006), so a
-- support row that exists at commit cannot disappear later.
--
-- Boundary (documented in docs/spec/GRAPH.md): the trigger fires for rows inserted from now on. Relationships written before this
-- migration are not re-validated (a migration must not fail on, or rewrite, historical rows). A superuser can still disable triggers
-- (ALTER TABLE ... DISABLE TRIGGER) or DROP them: that is outside what in-database constraints can defend, and is covered by the roles
-- in deploy/postgres (the application roles own nothing and cannot alter tables).
CREATE FUNCTION argus_relationship_needs_support() RETURNS trigger AS $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM relationship_support s WHERE s.relationship_id = NEW.id AND s.case_id = NEW.case_id) THEN
    RAISE EXCEPTION 'relationship % has no supporting artifact (no unsupported claims)', NEW.id USING ERRCODE = 'check_violation';
  END IF;
  RETURN NULL;
END;
$$ LANGUAGE plpgsql;

CREATE CONSTRAINT TRIGGER relationships_need_support AFTER INSERT ON relationships
  DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION argus_relationship_needs_support();

-- Recording order of graph runs. "Latest run" must not depend on wall clocks (two workers' clocks can disagree, timestamps can tie): the
-- repository assigns `seq` = max+1 inside the graph advisory lock, so it is the commit order. Existing rows are numbered by
-- (finished_at, id), the best information they carry; the append-only trigger is lifted ONLY for this one-time backfill.
ALTER TABLE graph_runs ADD COLUMN seq bigint;
ALTER TABLE graph_runs DISABLE TRIGGER graph_runs_append_only;
UPDATE graph_runs g SET seq = o.n FROM (SELECT id, row_number() OVER (ORDER BY finished_at, id) AS n FROM graph_runs) o WHERE g.id = o.id;
ALTER TABLE graph_runs ENABLE TRIGGER graph_runs_append_only;
ALTER TABLE graph_runs ALTER COLUMN seq SET NOT NULL;
ALTER TABLE graph_runs ADD CONSTRAINT graph_runs_seq_uniq UNIQUE (seq);
