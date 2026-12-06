-- 0017: second factor (TOTP + recovery codes) and OpenID Connect single sign-on (docs/MFA_SSO.md). Six APPEND-ONLY tables.
-- TOTP secrets are stored only sealed with AES-256-GCM under a key that is NOT in the database (ARGUS_MFA_KEY_FILE); recovery codes and
-- login states only as SHA-256. One row per accepted TOTP step or recovery code (UNIQUE) makes acceptance single use.
-- Applied by scripts/pg_migrate.sh.

CREATE TABLE auth_mfa_events (
  id            bigserial PRIMARY KEY,
  subject_id    text NOT NULL REFERENCES auth_users(subject_id),
  action        text NOT NULL CHECK (action IN ('enroll','activate','reset')),
  secret_enc    text CHECK (secret_enc IS NULL OR secret_enc LIKE 'v1:%'),
  recovery_json text CHECK (recovery_json IS NULL OR recovery_json::jsonb IS NOT NULL),
  at            text NOT NULL,
  by_actor      text NOT NULL CHECK (length(btrim(by_actor)) > 0),
  CHECK ((action = 'enroll') = (secret_enc IS NOT NULL)),
  CHECK ((action = 'activate') = (recovery_json IS NOT NULL))
);
CREATE INDEX auth_mfa_events_subject ON auth_mfa_events (subject_id, id);

CREATE TABLE auth_mfa_uses (
  id         bigserial PRIMARY KEY,
  subject_id text NOT NULL REFERENCES auth_users(subject_id),
  kind       text NOT NULL CHECK (kind IN ('totp','recovery')),
  ref        text NOT NULL CHECK (length(ref) BETWEEN 1 AND 64),
  at         text NOT NULL,
  UNIQUE (subject_id, kind, ref)
);

CREATE TABLE auth_external_identities (
  id               text PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 64),
  subject_id       text NOT NULL REFERENCES auth_users(subject_id),
  issuer           text NOT NULL CHECK (length(issuer) BETWEEN 1 AND 512),
  external_subject text NOT NULL CHECK (length(external_subject) BETWEEN 1 AND 255),
  created_by       text NOT NULL CHECK (length(btrim(created_by)) > 0),
  created_at       text NOT NULL
);
CREATE INDEX auth_external_identities_key ON auth_external_identities (issuer, external_subject);

CREATE TABLE auth_external_identity_revocations (
  identity_id text PRIMARY KEY REFERENCES auth_external_identities(id),
  revoked_by  text NOT NULL CHECK (length(btrim(revoked_by)) > 0),
  at          text NOT NULL
);

CREATE TABLE oidc_auth_requests (
  state_sha256  text PRIMARY KEY CHECK (state_sha256 ~ '^[0-9a-f]{64}$'),
  nonce         text NOT NULL CHECK (length(nonce) BETWEEN 16 AND 128),
  code_verifier text NOT NULL CHECK (length(code_verifier) BETWEEN 43 AND 128),
  created_at    text NOT NULL,
  expires_at    text NOT NULL
);

CREATE TABLE oidc_auth_request_uses (
  state_sha256 text PRIMARY KEY REFERENCES oidc_auth_requests(state_sha256),
  at           text NOT NULL
);

CREATE OR REPLACE FUNCTION argus_identity_append_only() RETURNS trigger AS $$
BEGIN
  RAISE EXCEPTION '% is append-only', TG_TABLE_NAME USING ERRCODE = 'check_violation';
END;
$$ LANGUAGE plpgsql;

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['auth_mfa_events','auth_mfa_uses','auth_external_identities','auth_external_identity_revocations',
                           'oidc_auth_requests','oidc_auth_request_uses'] LOOP
    EXECUTE format('CREATE TRIGGER %I BEFORE UPDATE OR DELETE ON %I FOR EACH ROW EXECUTE FUNCTION argus_identity_append_only()',
                   t || '_append_only', t);
    EXECUTE format('CREATE TRIGGER %I BEFORE TRUNCATE ON %I FOR EACH STATEMENT EXECUTE FUNCTION argus_identity_append_only()',
                   t || '_no_truncate', t);
  END LOOP;
END $$;
