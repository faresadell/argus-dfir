"""Real authentication: Argon2id passwords, server-side sessions, expiry, revocation, lockout, role and case
enforcement through the password/session authenticator. Uses cheap Argon2 parameters ONLY in tests (the production
floor is enforced separately and tested)."""
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from support import FakeClock, force_remove, write_synthetic  # noqa: E402

from argus_core.anchors import AnchorLog  # noqa: E402
from argus_core.auth import Permission, Principal, issue_principal  # noqa: E402
from argus_core.errors import AuthenticationError, AuthorizationError, ValidationError  # noqa: E402
from argus_core.hashchain import verify_chain  # noqa: E402
from argus_core.passwords import Argon2idHasher, Argon2Params, PasswordPolicy  # noqa: E402
from argus_core.repository import SqliteRepository  # noqa: E402
from argus_core.service import EvidenceService  # noqa: E402
from argus_core.session_auth import PasswordSessionAuthenticator, TOKEN_LEN, hash_token  # noqa: E402
from argus_core.store import EvidenceStore  # noqa: E402

CHEAP = Argon2idHasher(Argon2Params(memory_kib=64, iterations=1, lanes=1), production=False)
PW = "correct horse battery staple"


def pwf(name):  # per-user test password that does not contain the username (the policy forbids that)
    return PW + " " + name[::-1]


class Clock:
    def __init__(self):
        self.t = datetime(2026, 1, 1, tzinfo=timezone.utc)

    def __call__(self):
        return self.t

    def advance(self, **kw):
        self.t += timedelta(**kw)


class AuthBase(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="argus-authn-"))
        self.addCleanup(force_remove, self.tmp)
        self.clock = Clock()
        self.repo = SqliteRepository(self.tmp / "db.sqlite3")
        self.auth = PasswordSessionAuthenticator(self.repo, hasher=CHEAP, now=self.clock, session_ttl_s=3600,
                                                 max_failures=3, lockout_s=300)
        self.svc = EvidenceService(self.repo, EvidenceStore(self.tmp / "store"), AnchorLog(self.tmp / "anchors"),
                                   self.auth, clock=FakeClock())
        self.auth.bootstrap_admin("root.admin", PW)
        self.admin = self.auth.login("root.admin", PW).principal
        self.ex1 = self.make_user("alice", "examiner")
        self.ex2 = self.make_user("bob", "examiner")

    def make_user(self, name, role):
        self.svc.create_user(self.admin, name, pwf(name), role)
        return self.auth.login(name, pwf(name)).principal

    def login(self, name, pw=None):
        return self.auth.login(name, pw or pwf(name))


class PasswordTests(unittest.TestCase):
    def test_hash_verify_roundtrip_and_format(self):
        h = CHEAP.hash(PW)
        self.assertTrue(h.startswith("argon2id$v=1$m=64,t=1,p=1$"))
        self.assertTrue(CHEAP.verify(PW, h))
        self.assertFalse(CHEAP.verify(PW + "x", h))
        self.assertNotEqual(CHEAP.hash(PW), h)  # random salt
        self.assertNotIn(PW, h)

    def test_malformed_and_hostile_stored_values_are_rejected_not_executed(self):
        for bad in ("", "plain", "argon2id$v=1$m=999999999,t=1,p=1$AAAA$AAAA", "argon2id$v=1$m=64,t=1000,p=1$AAAA$AAAA",
                    "argon2id$v=1$m=64,t=1,p=1$!!$!!", None):
            self.assertFalse(CHEAP.verify(PW, bad))

    def test_production_parameter_floor(self):
        with self.assertRaises(ValidationError):
            Argon2idHasher(Argon2Params(memory_kib=64, iterations=1, lanes=1), production=True)
        Argon2idHasher(Argon2Params(), production=True)  # defaults satisfy the floor

    def test_needs_rehash_when_parameters_change(self):
        h = CHEAP.hash(PW)
        self.assertFalse(CHEAP.needs_rehash(h))
        stronger = Argon2idHasher(Argon2Params(memory_kib=128, iterations=1, lanes=1), production=False)
        self.assertTrue(stronger.needs_rehash(h))

    def test_policy(self):
        pol = PasswordPolicy()
        for bad in ("short", "a" * 12, "x" * 300, 123, "alice-is-here-1", "has\x00nul-char-long"):
            with self.assertRaises(ValidationError):
                pol.check(bad, "alice-is-here-1" if bad == "alice-is-here-1" else "alice")
        self.assertEqual(pol.check(PW, "alice"), PW)


class LoginAndSessionTests(AuthBase):
    def test_login_returns_opaque_token_and_stores_only_its_hash(self):
        r = self.login("alice")
        self.assertEqual(len(r.token), TOKEN_LEN)
        self.assertNotIn(r.token, repr(r))
        s = self.repo.get_session(hash_token(r.token))
        self.assertEqual(s.subject_id, r.principal.subject_id)
        import sqlite3
        db = sqlite3.connect(self.tmp / "db.sqlite3")
        dump = "\n".join(str(row) for t in ("auth_sessions", "auth_user_events", "audit_log", "auth_login_attempts")
                         for row in db.execute(f"SELECT * FROM {t}"))
        self.assertNotIn(r.token, dump)
        self.assertNotIn(PW, dump)  # passwords never stored

    def test_token_authenticates_and_roles_come_from_the_server(self):
        r = self.login("alice")
        p = self.auth.authenticate({"token": r.token})
        self.assertEqual((p.username, [x.value for x in p.roles]), ("alice", ["examiner"]))
        self.assertTrue(self.auth.is_current(p))

    def test_invalid_tokens_are_rejected(self):
        r = self.login("alice")
        for bad in (None, "", "x", r.token[:-1], r.token + "a", r.token[:-1] + ("A" if r.token[-1] != "A" else "B"),
                    "argus1_" + "A" * 43, {"token": r.token}, "argus1_é" + "a" * 42):
            with self.assertRaises(AuthenticationError):
                self.auth.authenticate({"token": bad})
        for bad_creds in ({}, {"username": "alice"}, {"username": "alice", "password": pwf("alice")}, None):
            with self.assertRaises(AuthenticationError):
                self.auth.authenticate(bad_creds)

    def test_client_supplied_identity_is_never_trusted(self):
        r = self.login("alice")
        with self.assertRaises(AuthenticationError):  # a username/subject next to a valid token changes nothing
            self.auth.authenticate({"username": "root.admin", "subject_id": self.admin.subject_id})
        p = self.auth.authenticate({"token": r.token, "username": "root.admin", "subject_id": self.admin.subject_id})
        self.assertEqual(p.username, "alice")

    def test_session_expires(self):
        r = self.login("alice")
        p = self.auth.authenticate({"token": r.token})
        self.clock.advance(seconds=3599)
        self.assertTrue(self.auth.is_current(p))
        self.clock.advance(seconds=2)
        self.assertFalse(self.auth.is_current(p))
        with self.assertRaises(AuthenticationError):
            self.auth.authenticate({"token": r.token})
        with self.assertRaises(AuthenticationError):
            self.svc.create_case(p, "too late")

    def test_logout_revokes_immediately_and_is_audited(self):
        r = self.login("alice")
        p = self.auth.authenticate({"token": r.token})
        self.svc.logout(p)
        with self.assertRaises(AuthenticationError):
            self.auth.authenticate({"token": r.token})
        with self.assertRaises(AuthenticationError):
            self.svc.create_case(p, "after logout")
        actions = [e.payload["action"] for e in self.repo.audit_chain()]
        self.assertIn("session_revoked", actions)
        self.assertIn("login_succeeded", actions)

    def test_other_sessions_survive_a_single_logout(self):
        a, b = self.login("alice"), self.login("alice")
        self.svc.logout(a.principal)
        self.assertTrue(self.auth.is_current(self.auth.authenticate({"token": b.token})))

    def test_principal_from_another_authenticator_or_without_session_is_not_current(self):
        other = PasswordSessionAuthenticator(self.repo, hasher=CHEAP, now=self.clock)
        r = self.login("alice")
        self.assertFalse(other.is_current(r.principal))
        self.assertFalse(self.auth.is_current(issue_principal(self.auth, r.principal.subject_id, "alice", ["examiner"])))
        self.assertFalse(self.auth.is_current(issue_principal(self.auth, r.principal.subject_id, "alice", ["admin"],
                                                              session_id=r.principal.session_id)))  # role mismatch
        with self.assertRaises(AuthenticationError):
            self.svc.create_case(issue_principal(self.auth, r.principal.subject_id, "alice", ["admin"],
                                                 session_id=r.principal.session_id), "x")


class LockoutAndEnumerationTests(AuthBase):
    def test_wrong_password_unknown_user_and_disabled_give_the_same_error(self):
        self.svc.set_user_disabled(self.admin, self.ex2.subject_id, True)
        msgs = set()
        for u, pw in (("alice", "wrong password 123"), ("nobody.here", "wrong password 123"), ("bob", pwf("bob")),
                      ("not a valid name!", "x")):
            with self.assertRaises(AuthenticationError) as cm:
                self.auth.login(u, pw)
            msgs.add(str(cm.exception))
        self.assertEqual(msgs, {"invalid credentials"})

    def test_lockout_after_repeated_failures_then_expires(self):
        for _ in range(3):
            with self.assertRaises(AuthenticationError):
                self.auth.login("alice", "wrong password 123")
        with self.assertRaises(AuthenticationError):  # correct password is refused while locked
            self.login("alice")
        self.clock.advance(seconds=301)
        self.assertTrue(self.login("alice").token)

    def test_success_resets_the_failure_count(self):
        for _ in range(2):
            with self.assertRaises(AuthenticationError):
                self.auth.login("alice", "wrong password 123")
        self.login("alice")
        for _ in range(2):
            with self.assertRaises(AuthenticationError):
                self.auth.login("alice", "wrong password 123")
        self.assertTrue(self.login("alice").token)  # 2 failures after the success: still below the limit

    def test_failures_for_existing_users_are_audited_unknown_users_are_not_in_the_chain(self):
        before = len(self.repo.audit_chain())
        for _ in range(2):
            with self.assertRaises(AuthenticationError):
                self.auth.login("ghost.user", "wrong password 123")
        self.assertEqual(len(self.repo.audit_chain()), before)
        with self.assertRaises(AuthenticationError):
            self.auth.login("alice", "wrong password 123")
        self.assertEqual([e.payload["action"] for e in self.repo.audit_chain()[before:]], ["login_failed"])
        self.assertEqual(len(self.repo.recent_logins("ghost.user", 10)), 2)


class RevocationTests(AuthBase):
    def test_disable_revokes_existing_sessions_and_blocks_login(self):
        r = self.login("alice")
        self.svc.set_user_disabled(self.admin, r.principal.subject_id, True)
        self.assertFalse(self.auth.is_current(r.principal))
        with self.assertRaises(AuthenticationError):
            self.svc.create_case(r.principal, "x")
        with self.assertRaises(AuthenticationError):
            self.login("alice")
        self.svc.set_user_disabled(self.admin, r.principal.subject_id, False)
        self.assertFalse(self.auth.is_current(r.principal), "re-enabling must not resurrect old sessions")
        self.assertTrue(self.login("alice").token)

    def test_role_change_forces_relogin(self):
        r = self.login("alice")
        self.svc.set_user_role(self.admin, r.principal.subject_id, "admin")
        self.assertFalse(self.auth.is_current(r.principal))
        self.assertEqual([x.value for x in self.login("alice").principal.roles], ["admin"])

    def test_password_change_invalidates_all_sessions(self):
        a, b = self.login("alice"), self.login("alice")
        self.svc.change_password(a.principal, pwf("alice"), "a brand new passphrase")
        for r in (a, b):
            self.assertFalse(self.auth.is_current(r.principal))
        with self.assertRaises(AuthenticationError):
            self.login("alice")
        self.assertTrue(self.auth.login("alice", "a brand new passphrase").token)

    def test_change_password_needs_the_old_password_and_counts_toward_lockout(self):
        r = self.login("alice")
        for _ in range(3):
            with self.assertRaises(AuthenticationError):
                self.svc.change_password(r.principal, "wrong old password", "a brand new passphrase")
        with self.assertRaises(AuthenticationError):
            self.svc.change_password(r.principal, pwf("alice"), "a brand new passphrase")  # locked now
        self.assertTrue(self.auth.login("root.admin", PW).token)  # other accounts unaffected

    def test_admin_revoke_sessions_and_reset_password(self):
        r = self.login("alice")
        self.svc.revoke_user_sessions(self.admin, r.principal.subject_id)
        self.assertFalse(self.auth.is_current(r.principal))
        self.svc.reset_user_password(self.admin, r.principal.subject_id, "reset by the administrator")
        self.assertTrue(self.auth.login("alice", "reset by the administrator").token)

    def test_event_history_is_append_only(self):
        import sqlite3
        self.svc.logout(self.login("alice").principal)  # row triggers only fire when rows exist: make sure every table has one
        with self.assertRaises(AuthenticationError):
            self.auth.login("alice", "wrong password 123")
        db = sqlite3.connect(self.tmp / "db.sqlite3")
        for t in ("auth_users", "auth_user_events", "auth_sessions", "auth_session_revocations", "auth_login_attempts"):
            with self.assertRaises(sqlite3.DatabaseError):
                db.execute(f"DELETE FROM {t}")
            col = {"auth_users": "username", "auth_user_events": "action", "auth_sessions": "subject_id",
                   "auth_session_revocations": "reason", "auth_login_attempts": "detail"}[t]
            with self.assertRaises(sqlite3.DatabaseError):
                db.execute(f"UPDATE {t} SET {col}={col}")


class BootstrapAndAdministrationTests(AuthBase):
    def test_bootstrap_only_once(self):
        with self.assertRaises(ValidationError):
            self.auth.bootstrap_admin("second.admin", PW)

    def test_duplicate_and_invalid_usernames_and_weak_passwords(self):
        with self.assertRaises(ValidationError):
            self.svc.create_user(self.admin, "ALICE", PW, "examiner")  # case-insensitive duplicate
        for bad in ("ab", "-bad", "has space", "x" * 65, "semi;colon", 5, ""):
            with self.assertRaises(ValidationError):
                self.svc.create_user(self.admin, bad, PW, "examiner")
        with self.assertRaises(ValidationError):
            self.svc.create_user(self.admin, "newuser", "short", "examiner")

    def test_exactly_one_known_role(self):
        for bad in ("superuser", "", None):
            with self.assertRaises(ValidationError):
                self.svc.create_user(self.admin, "newuser", PW, bad)
        with self.assertRaises(ValidationError):
            self.auth.create_user("x", "newuser", PW, ["admin", "examiner"])

    def test_examiner_cannot_administer_accounts_or_escalate(self):
        sid = self.ex2.subject_id
        for call in (lambda: self.svc.create_user(self.ex1, "evil", PW, "admin"),
                     lambda: self.svc.set_user_role(self.ex1, self.ex1.subject_id, "admin"),
                     lambda: self.svc.set_user_role(self.ex1, sid, "admin"),
                     lambda: self.svc.set_user_disabled(self.ex1, sid, True),
                     lambda: self.svc.reset_user_password(self.ex1, sid, "attacker chosen pass"),
                     lambda: self.svc.revoke_user_sessions(self.ex1, sid),
                     lambda: self.svc.list_users(self.ex1)):
            with self.assertRaises(AuthorizationError):
                call()
        self.assertEqual([x.value for x in self.login("alice").principal.roles], ["examiner"])

    def test_admin_cannot_modify_or_disable_own_account(self):
        for call in (lambda: self.svc.set_user_role(self.admin, self.admin.subject_id, "examiner"),
                     lambda: self.svc.set_user_disabled(self.admin, self.admin.subject_id, True),
                     lambda: self.svc.reset_user_password(self.admin, self.admin.subject_id, "another long password")):
            with self.assertRaises(AuthorizationError):
                call()

    def test_listing_never_exposes_credential_verifiers(self):
        users = self.svc.list_users(self.admin)
        self.assertEqual({u["username"] for u in users}, {"root.admin", "alice", "bob"})
        self.assertNotIn("argon2id", repr(users))
        self.assertNotIn("password_hash", repr(users))
        self.assertNotIn("argon2id", repr(self.repo.get_user(self.admin.subject_id)))

    def test_account_changes_are_audited_without_secrets_and_chains_stay_valid(self):
        self.svc.reset_user_password(self.admin, self.ex1.subject_id, "reset by the administrator")
        entries = self.repo.audit_chain()
        self.assertTrue(verify_chain(entries).ok)
        text = repr([e.payload for e in entries])
        self.assertNotIn("argon2id", text)
        self.assertNotIn("reset by the administrator", text)
        actions = [e.payload["action"] for e in entries]
        for a in ("user_created", "user_password_changed", "login_succeeded"):
            self.assertIn(a, actions)
        self.assertTrue(self.svc.verify_audit_chain(self.admin).ok)  # anchors written by the authenticator too


class CaseIsolationWithRealSessionsTests(AuthBase):
    def test_membership_and_roles_apply_to_session_principals(self):
        case = self.svc.create_case(self.ex1, "alice case")
        src = self.tmp / "e.bin"
        write_synthetic(src, 100_000)
        rec = self.svc.ingest(self.ex1, case.id, src)
        for call in (lambda: self.svc.get_case(self.ex2, case.id), lambda: self.svc.verify(self.ex2, rec.id),
                     lambda: self.svc.get_case(self.ex2, "no-such-case")):
            with self.assertRaises(AuthorizationError) as cm:
                call()
            self.assertEqual(str(cm.exception), "access denied")  # unknown and forbidden are indistinguishable
        self.svc.grant_case_access(self.ex1, case.id, self.ex2.subject_id)
        self.assertEqual(self.svc.verify(self.ex2, rec.id).result, "match")
        self.svc.revoke_case_access(self.ex1, case.id, self.ex2.subject_id)
        with self.assertRaises(AuthorizationError):
            self.svc.verify(self.ex2, rec.id)
        with self.assertRaises(AuthorizationError):  # admin: oversight yes, evidence work no
            self.svc.create_case(self.admin, "x")
        self.assertEqual(self.svc.verify(self.admin, rec.id).result, "match")
        with self.assertRaises(AuthorizationError):
            self.svc.list_findings(self.admin, case.id)

    def test_audit_actor_is_the_session_subject(self):
        case = self.svc.create_case(self.ex1, "c")
        created = [e.payload for e in self.repo.audit_chain() if e.payload["action"] == "case_created"][0]
        self.assertEqual(created["actor"], f"user:{self.ex1.subject_id}")
        self.assertEqual(case.created_by, f"user:{self.ex1.subject_id}")

    def test_expired_session_cannot_reach_evidence(self):
        case = self.svc.create_case(self.ex1, "c")
        src = self.tmp / "e.bin"
        write_synthetic(src, 10_000)
        rec = self.svc.ingest(self.ex1, case.id, src)
        self.clock.advance(hours=2)
        for call in (lambda: self.svc.verify(self.ex1, rec.id), lambda: self.svc.open_for_analysis(self.ex1, rec.id, "x"),
                     lambda: self.svc.custody_log(self.ex1, rec.id)):
            with self.assertRaises(AuthenticationError):
                call()


if __name__ == "__main__":
    unittest.main()
