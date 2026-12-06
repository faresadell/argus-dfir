-- Engine runner: the database privileges its OWN authentication needs, on top of argus_worker (apply after grants_worker.sql).
--
-- The runner logs in with a password like any client (argus_core.session_auth): it reads the account's event history (including the
-- password hash, to verify the password and, when the cost parameters changed, to append a re-hashed one), records the login attempt,
-- creates and revokes its own sessions. It gets nothing else from the API's privileges: it cannot create cases, upload evidence,
-- create users through any table other than this event stream, or submit engine requests.
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM argus_runner;
GRANT SELECT, INSERT ON auth_user_events, auth_login_attempts, auth_sessions, auth_session_revocations TO argus_runner;
GRANT SELECT ON auth_users TO argus_runner;
-- Migration 0017: login reads whether the account has a second factor (runner accounts should not have one).
GRANT SELECT ON auth_mfa_events, auth_mfa_uses TO argus_runner;
GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO argus_runner;
