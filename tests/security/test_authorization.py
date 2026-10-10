"""Authorization and audit-identity tests: allow AND deny for every sensitive service operation."""
import ast
import inspect
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from support import CORE, ServiceTestCase, dev_auth, force_remove  # noqa: E402

from argus_core.auth import Permission, Principal, UnconfiguredAuthenticator
from argus_core.config import Config
from argus_core.errors import AuthenticationError, AuthorizationError
from argus_core.service import EvidenceService

# operation -> (required permission, callable(test, principal))
OPS = {
    "create_case": (Permission.CASE_CREATE, lambda t, p: t.svc.create_case(p, "authz case")),
    "ingest": (Permission.EVIDENCE_INGEST, lambda t, p: t.svc.ingest(p, t.case.id, t.src_file)),
    "verify": (Permission.EVIDENCE_VERIFY, lambda t, p: t.svc.verify(p, t.rec.id)),
    "open_for_analysis": (Permission.EVIDENCE_OPEN, lambda t, p: t.svc.open_for_analysis(p, t.rec.id, "authz-test")),
    "custody_log": (Permission.CUSTODY_READ, lambda t, p: t.svc.custody_log(p, t.rec.id)),
    "verify_custody_chain": (Permission.CUSTODY_VERIFY, lambda t, p: t.svc.verify_custody_chain(p, t.rec.id)),
    "verify_audit_chain": (Permission.AUDIT_VERIFY, lambda t, p: t.svc.verify_audit_chain(p)),
}
# the expected policy is written out independently of ROLE_PERMISSIONS so a policy change must be deliberate
EXPECTED = {
    "examiner": {"create_case", "ingest", "verify", "open_for_analysis", "custody_log", "verify_custody_chain"},
    "admin": {"verify", "custody_log", "verify_custody_chain", "verify_audit_chain"},
    "norole": set(),
}


class AuthzBase(ServiceTestCase):
    def setUp(self):
        super().setUp()
        self.rec, self.src_file, _ = self.ingest()
        self.norole = self.auth.authenticate({"username": "norole"})
        self.who = {"examiner": self.examiner, "admin": self.admin, "norole": self.norole}

    def audit(self):
        return [e.payload for e in self.svc.repo.audit_chain()]


class AllowAndDenyMatrix(AuthzBase):
    def test_every_operation_for_every_role(self):
        self.assertEqual(set(OPS), set(m for m, f in inspect.getmembers(EvidenceService, inspect.isfunction)
                                       if hasattr(f, "__required_permission__")))
        for role, allowed in EXPECTED.items():
            for op, (perm, call) in OPS.items():
                with self.subTest(role=role, op=op):
                    if op in allowed:
                        call(self, self.who[role])
                    else:
                        before = len(self.audit())
                        with self.assertRaises(AuthorizationError):
                            call(self, self.who[role])
                        last = self.audit()[before:]
                        self.assertEqual([e["action"] for e in last], ["authz_denied"])
                        self.assertEqual(last[0]["actor"], self.who[role].actor_id)
                        self.assertEqual(last[0]["details"]["permission"], perm.value)

    def test_registry_matches_policy_expectations(self):
        # EXPECTED (written by hand) and the real policy must agree for every role/operation pair.
        for role, allowed in EXPECTED.items():
            p = self.who[role]
            self.assertEqual({op for op, (perm, _) in OPS.items() if p.can(perm)}, allowed, role)

    def test_denied_operations_have_no_side_effects(self):
        custody_before = len(self.svc.custody_log(self.examiner, self.rec.id))
        evidence_dirs = sorted(p.name for p in self.svc.store.objects.iterdir())
        for role in ("admin", "norole"):
            with self.assertRaises(AuthorizationError):
                self.svc.ingest(self.who[role], self.case.id, self.src_file)
            with self.assertRaises(AuthorizationError):
                self.svc.open_for_analysis(self.who[role], self.rec.id, "x") if role == "norole" \
                    else self.svc.create_case(self.who[role], "nope")
        with self.assertRaises(AuthorizationError):
            self.svc.verify(self.norole, self.rec.id)
        self.assertEqual(len(self.svc.custody_log(self.examiner, self.rec.id)), custody_before)
        self.assertEqual(sorted(p.name for p in self.svc.store.objects.iterdir()), evidence_dirs)
        self.assertEqual(list(self.svc.store.incoming.iterdir()), [])
        self.assertNotIn("analysis_access_granted", [e["action"] for e in self.audit()])

    def test_admin_cannot_obtain_evidence_path(self):
        with self.assertRaises(AuthorizationError):
            self.svc.open_for_analysis(self.admin, self.rec.id, "admin tries")

    def test_audit_chain_and_anchors_remain_valid_after_denials(self):
        with self.assertRaises(AuthorizationError):
            self.svc.create_case(self.admin, "nope")
        self.assertTrue(self.svc.verify_audit_chain(self.admin).ok)


class AuditIdentity(AuthzBase):
    def test_actor_is_derived_from_principal_for_every_audit_and_custody_entry(self):
        self.svc.verify(self.examiner2, self.rec.id)
        self.svc.open_for_analysis(self.examiner, self.rec.id, "test")
        with self.assertRaises(AuthorizationError):
            self.svc.create_case(self.admin, "denied")
        valid = {p.actor_id for p in (self.examiner, self.examiner2, self.admin)}
        for e in self.audit():
            self.assertIn(e["actor"], valid)
        for ev in self.svc.custody_log(self.examiner, self.rec.id):
            self.assertIn(ev.actor, valid)
        self.assertEqual(self.svc.custody_log(self.examiner, self.rec.id)[0].actor, self.examiner.actor_id)
        self.assertIn(self.examiner2.actor_id, [e.actor for e in self.svc.custody_log(self.examiner, self.rec.id)])

    def test_methods_have_no_caller_supplied_actor_parameter(self):
        for name in OPS:
            params = inspect.signature(getattr(EvidenceService, name)).parameters
            self.assertNotIn("actor", params, name)
            self.assertEqual(list(params)[:2], ["self", "principal"], name)
        with self.assertRaises(TypeError):
            self.svc.verify(self.examiner, self.rec.id, actor="root")

    def test_denial_target_is_sanitized_in_audit(self):
        with self.assertRaises(AuthorizationError):
            self.svc.ingest(self.admin, "evil\n" + "x" * 1000, self.src_file)
        d = self.audit()[-1]
        self.assertEqual(d["action"], "authz_denied")
        self.assertLessEqual(len(d["object_id"]), 128)
        self.assertNotIn("\n", d["object_id"])


class AuthenticationFailures(AuthzBase):
    def test_non_principals_are_rejected(self):
        class Fake:  # duck-typed lookalike that claims every permission
            roles = frozenset()
            actor_id = "user:root"

            def can(self, _):
                return True
        before = len(self.audit())
        for forged in ("examiner1", None, {"username": "examiner1", "roles": ["examiner"]}, Fake(), 42):
            with self.assertRaises(AuthenticationError):
                self.svc.create_case(forged, "forged")
            with self.assertRaises(AuthenticationError):
                self.svc.verify_audit_chain(forged)
        self.assertEqual(len(self.audit()), before)  # unauthenticated attempts have no identity to record

    def test_principal_cannot_be_forged_through_the_constructor(self):
        with self.assertRaises(AuthenticationError):
            Principal("u-ex1", "examiner1", ["admin"], self.auth)

    def test_principal_from_other_authenticator_rejected(self):
        foreign = dev_auth().authenticate({"username": "examiner1"})
        with self.assertRaises(AuthenticationError):
            self.svc.create_case(foreign, "foreign")

    def test_revoked_principal_loses_access_immediately(self):
        self.svc.verify(self.examiner, self.rec.id)
        self.auth.disable("examiner1")
        with self.assertRaises(AuthenticationError):
            self.svc.verify(self.examiner, self.rec.id)
        with self.assertRaises(AuthenticationError):
            self.svc.open_for_analysis(self.examiner, self.rec.id, "after revoke")

    def test_service_requires_an_authenticator(self):
        tmp = Path(tempfile.mkdtemp(prefix="argus-noauth-"))
        try:
            with self.assertRaises(AuthenticationError):
                EvidenceService.open(tmp / "d", None)
        finally:
            force_remove(tmp)

    def test_unconfigured_authenticator_blocks_everything(self):
        tmp = Path(tempfile.mkdtemp(prefix="argus-unconf-"))
        try:
            svc = EvidenceService.open(tmp / "d", UnconfiguredAuthenticator())
            with self.assertRaises(AuthenticationError):
                svc.create_case(self.examiner, "x")  # a principal minted elsewhere is not current here
            with self.assertRaises(AuthenticationError):
                svc.verify_audit_chain(self.admin)
        finally:
            force_remove(tmp)


class NoNetworkSurface(unittest.TestCase):
    """Network access stays closed: the package contains no listener, server or HTTP stack (static check)."""
    FORBIDDEN = {"socket", "socketserver", "http.server", "xmlrpc.server", "asyncio", "ssl", "flask", "fastapi",
                 "uvicorn", "aiohttp", "starlette", "tornado", "gunicorn", "wsgiref", "urllib.request", "http.client"}

    def test_no_network_modules_imported(self):
        offenders = []
        for f in (CORE / "argus_core").glob("*.py"):
            for n in ast.walk(ast.parse(f.read_text())):
                mods = [a.name for a in n.names] if isinstance(n, ast.Import) else \
                    [n.module or ""] if isinstance(n, ast.ImportFrom) else []
                for m in mods:
                    if m in self.FORBIDDEN or m.split(".")[0] in self.FORBIDDEN - {"http.server", "xmlrpc.server",
                                                                                   "urllib.request", "http.client"}:
                        offenders.append((f.name, m))
        self.assertEqual(offenders, [])

    def test_config_has_no_bind_address(self):
        self.assertFalse([f for f in Config.__dataclass_fields__ if f in ("host", "port", "bind", "listen")])


if __name__ == "__main__":
    unittest.main()
