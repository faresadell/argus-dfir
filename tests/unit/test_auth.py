import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from support import dev_auth  # noqa: E402,F401  (also puts packages/core on sys.path)

from argus_core.auth import (Authenticator, Permission, Principal, Role, ROLE_PERMISSIONS, UnconfiguredAuthenticator,
                             issue_principal)
from argus_core.devauth import DevIdentityAuthenticator
from argus_core.errors import AuthenticationError, ConfigError, ValidationError


class PrincipalTests(unittest.TestCase):
    def test_cannot_be_constructed_directly(self):
        with self.assertRaises(AuthenticationError):
            Principal("u1", "alice", ["examiner"], None)
        with self.assertRaises(AuthenticationError):
            Principal("u1", "alice", ["examiner"], None, _issuer=object())

    def test_immutable(self):
        p = issue_principal(None, "u1", "alice", ["examiner"])
        for attr, val in (("_roles", frozenset({Role.ADMIN})), ("roles", frozenset()), ("_subject_id", "u2")):
            with self.assertRaises(AttributeError):
                setattr(p, attr, val)
        with self.assertRaises(AttributeError):
            del p._roles

    def test_unknown_role_is_rejected_not_dropped(self):
        with self.assertRaises(ValidationError):
            issue_principal(None, "u1", "alice", ["examiner", "superuser"])

    def test_identity_fields_validated(self):
        for bad in ("", "  ", None, "a\nb", "x" * 129):
            with self.assertRaises(ValidationError):
                issue_principal(None, bad, "alice", [])
            with self.assertRaises(ValidationError):
                issue_principal(None, "u1", bad, [])

    def test_actor_id_is_derived_from_subject(self):
        self.assertEqual(issue_principal(None, "u-9", "alice", []).actor_id, "user:u-9")

    def test_no_roles_means_no_permissions(self):
        p = issue_principal(None, "u1", "nobody", [])
        self.assertFalse(any(p.can(x) for x in Permission))


class PolicyTests(unittest.TestCase):
    def test_policy_only_references_defined_roles_and_permissions(self):
        self.assertEqual(set(ROLE_PERMISSIONS), set(Role))
        for perms in ROLE_PERMISSIONS.values():
            self.assertTrue(perms <= set(Permission))

    def test_policy_is_read_only(self):
        with self.assertRaises(TypeError):
            ROLE_PERMISSIONS[Role.ADMIN] = frozenset(Permission)

    def test_separation_of_duties(self):
        admin, ex = ROLE_PERMISSIONS[Role.ADMIN], ROLE_PERMISSIONS[Role.EXAMINER]
        for p in (Permission.CASE_CREATE, Permission.EVIDENCE_INGEST, Permission.EVIDENCE_OPEN):
            self.assertNotIn(p, admin)
            self.assertIn(p, ex)
        self.assertIn(Permission.AUDIT_VERIFY, admin)
        self.assertNotIn(Permission.AUDIT_VERIFY, ex)

    def test_every_permission_is_granted_to_some_role(self):
        granted = set().union(*ROLE_PERMISSIONS.values())
        self.assertEqual(granted, set(Permission))


class AuthenticatorTests(unittest.TestCase):
    def test_protocol_and_unconfigured_fail_closed(self):
        u = UnconfiguredAuthenticator()
        self.assertIsInstance(u, Authenticator)
        with self.assertRaises(AuthenticationError):
            u.authenticate({"username": "alice"})
        self.assertFalse(u.is_current(issue_principal(None, "u1", "alice", ["admin"])))

    def test_dev_authenticator_refused_in_production(self):
        with self.assertRaises(ConfigError):
            DevIdentityAuthenticator([], env="production")

    def test_dev_authenticator_unknown_and_disabled(self):
        a = dev_auth()
        with self.assertRaises(AuthenticationError):
            a.authenticate({"username": "mallory"})
        with self.assertRaises(AuthenticationError):
            a.authenticate({})
        p = a.authenticate({"username": "examiner1"})
        self.assertTrue(a.is_current(p))
        a.disable("examiner1")
        self.assertFalse(a.is_current(p))
        with self.assertRaises(AuthenticationError):
            a.authenticate({"username": "examiner1"})

    def test_principal_from_another_authenticator_is_not_current(self):
        p = dev_auth().authenticate({"username": "admin1"})
        self.assertFalse(dev_auth().is_current(p))


if __name__ == "__main__":
    unittest.main()
