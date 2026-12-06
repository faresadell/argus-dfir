-- 0012: licence installations. APPEND-ONLY; the newest row is the current licence. Each install is mirrored into audit_log
-- (action `license_installed`) by the application in the same transaction. Applied inside one transaction by scripts/pg_migrate.sh.

CREATE TABLE license_installs (
  id              bigserial PRIMARY KEY,
  license_id      text NOT NULL CHECK (length(license_id) BETWEEN 1 AND 128),
  document        text NOT NULL CHECK (length(document) BETWEEN 2 AND 65536),
  document_sha256 text NOT NULL CHECK (document_sha256 ~ '^[0-9a-f]{64}$'),
  installed_by    text NOT NULL CHECK (length(btrim(installed_by)) > 0),
  installed_at    text NOT NULL
);

CREATE FUNCTION argus_license_installs_append_only() RETURNS trigger AS $$
BEGIN
  RAISE EXCEPTION 'license_installs is append-only' USING ERRCODE = 'check_violation';
END;
$$ LANGUAGE plpgsql;
CREATE TRIGGER license_installs_append_only BEFORE UPDATE OR DELETE ON license_installs FOR EACH ROW EXECUTE FUNCTION argus_license_installs_append_only();
CREATE TRIGGER license_installs_no_truncate BEFORE TRUNCATE ON license_installs FOR EACH STATEMENT EXECUTE FUNCTION argus_license_installs_append_only();
