-- 0003: users, credentials, sessions, login attempts. Applied inside a single transaction by scripts/pg_migrate.sh.
-- Everything is append-only (row triggers block UPDATE/DELETE, statement triggers block TRUNCATE):
--   * a user's current state (password hash, roles, disabled) is the LAST relevant event in auth_user_events
--   * a session is revoked by inserting into auth_session_revocations, never by editing the session
-- Session tokens are never stored: only their SHA-256 (the tokens are 256-bit random values, so a plain hash suffices).

CREATE TABLE auth_users (
  subject_id    text PRIMARY KEY CHECK (length(subject_id) BETWEEN 1 AND 128),
  username      text NOT NULL CHECK (length(username) BETWEEN 3 AND 64),
  username_norm text NOT NULL UNIQUE CHECK (length(username_norm) BETWEEN 3 AND 64),
  created_at    text NOT NULL,
  created_by    text NOT NULL CHECK (length(created_by) > 0)
);

CREATE TABLE auth_user_events (
  id            bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  subject_id    text NOT NULL REFERENCES auth_users(subject_id),
  action        text NOT NULL CHECK (action IN ('set_password','set_roles','disable','enable','revoke_sessions')),
  password_hash text,
  roles_json    text,
  at            text NOT NULL,
  by_actor      text NOT NULL CHECK (length(by_actor) > 0),
  CHECK (action <> 'set_password' OR password_hash IS NOT NULL),
  CHECK (action <> 'set_roles' OR roles_json IS NOT NULL)
);
CREATE INDEX auth_user_events_subject ON auth_user_events (subject_id, id);

CREATE TABLE auth_sessions (
  token_hash      text PRIMARY KEY CHECK (token_hash ~ '^[0-9a-f]{64}$'),
  subject_id      text NOT NULL REFERENCES auth_users(subject_id),
  issued_at       text NOT NULL,
  expires_at      text NOT NULL,
  event_watermark bigint NOT NULL CHECK (event_watermark >= 0)
);
CREATE INDEX auth_sessions_subject ON auth_sessions (subject_id);

CREATE TABLE auth_session_revocations (
  token_hash text PRIMARY KEY REFERENCES auth_sessions(token_hash),
  at         text NOT NULL,
  reason     text NOT NULL CHECK (length(reason) > 0)
);

CREATE TABLE auth_login_attempts (
  id            bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  username_norm text NOT NULL CHECK (length(username_norm) BETWEEN 1 AND 64),
  subject_id    text,
  success       integer NOT NULL CHECK (success IN (0,1)),
  at            text NOT NULL,
  detail        text NOT NULL
);
CREATE INDEX auth_login_attempts_user ON auth_login_attempts (username_norm, id);

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['auth_users','auth_user_events','auth_sessions','auth_session_revocations',
                           'auth_login_attempts'] LOOP
    EXECUTE format('CREATE TRIGGER %I BEFORE UPDATE OR DELETE ON %I FOR EACH ROW EXECUTE FUNCTION argus_reject_mutation()',
                   t || '_append_only', t);
    EXECUTE format('CREATE TRIGGER %I BEFORE TRUNCATE ON %I FOR EACH STATEMENT EXECUTE FUNCTION argus_reject_mutation()',
                   t || '_no_truncate', t);
  END LOOP;
END $$;
