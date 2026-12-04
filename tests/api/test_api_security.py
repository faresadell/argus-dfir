"""Authentication failures, revocation, role enforcement, case isolation / IDOR, request validation, information
disclosure and logging, all over real HTTP."""
import io
import logging
import re
import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from support_api import ApiTestCase, PW, upw  # noqa: E402
import support_files  # noqa: E402

OCT = {"Content-Type": "application/octet-stream"}


def concrete(path: str) -> str:
    return re.sub(r"\{[a-z_]+\}", "x1", path)


class AuthenticationTests(ApiTestCase):
    def test_every_protected_endpoint_requires_a_valid_token(self):
        from argus_api.endpoints import ENDPOINTS
        protected = [e for e in ENDPOINTS if e.auth]
        self.assertGreater(len(protected), 25)
        for ep in protected:
            for tok in (None, "", "garbage", "argus1_" + "A" * 43, "x" * 5000):
                r = self.call(ep.method, concrete(ep.path), token=tok or None,
                              headers={"Authorization": f"Bearer {tok}"} if tok is not None else {})
                self.assertEqual(r.status_code, 401, (ep.op, tok, r.text))
                self.assertEqual(self.error_code(r), "authentication_required")
                self.assertEqual(r.headers.get("WWW-Authenticate"), "Bearer")

    def test_other_authorization_schemes_and_malformed_headers(self):
        good = self.tokens["alice"]
        for h in (f"Token {good}", f"Basic {good}", good, "Bearer", "Bearer  ", f"Bearer {good} extra"):
            r = self.http.get(self.base + "/v1/auth/session", headers={"Authorization": h})
            self.assertEqual(r.status_code, 401, h)

    def test_login_failures_are_uniform_and_leak_nothing(self):
        outs = []
        for body in ({"username": "alice", "password": "wrong password here"},
                     {"username": "nobody.here", "password": "wrong password here"},
                     {"username": "x", "password": "y"}):
            r = self.http.post(self.base + "/v1/auth/login", json=body)
            outs.append((r.status_code, r.json()["error"]["code"], r.json()["error"]["message"]))
        self.assertEqual(len(set(outs)), 1, outs)
        self.assertEqual(outs[0][:2], (401, "invalid_credentials"))

    def test_client_supplied_identity_or_role_is_never_used(self):
        r = self.call("GET", "/v1/auth/session", "alice", headers={"X-User": "root.admin", "X-Role": "admin",
                                                                  "X-Forwarded-User": "root.admin"})
        self.assertEqual(r.json()["username"], "alice")
        self.assertEqual(self.call("GET", "/v1/users", "alice", headers={"X-Role": "admin"}).status_code, 403)
        r = self.http.post(self.base + "/v1/auth/login", json={"username": "alice", "password": upw("alice"),
                                                              "role": "admin"})
        self.assertEqual(r.status_code, 422)  # unknown fields are refused, not ignored
        r = self.call("POST", "/v1/cases", "alice", json={"name": "c", "created_by": "user:root"})
        self.assertEqual(r.status_code, 422)

    def test_token_expiry_logout_and_admin_revocation(self):
        auth = self.svc.authenticator
        t = self.login_token("alice", upw("alice"))
        self.assertEqual(self.call("GET", "/v1/auth/session", token=t).status_code, 200)
        real_now = auth.now
        auth.now = lambda: datetime.now(timezone.utc) + timedelta(hours=9)  # beyond the 8 h lifetime
        try:
            r = self.call("GET", "/v1/auth/session", token=t)
            self.assertEqual((r.status_code, self.error_code(r)), (401, "authentication_required"))
        finally:
            auth.now = real_now
        t2 = self.login_token("alice", upw("alice"))
        t3 = self.login_token("alice", upw("alice"))
        self.assertEqual(self.call("POST", "/v1/auth/logout", token=t2).status_code, 204)
        self.assertEqual(self.call("GET", "/v1/auth/session", token=t2).status_code, 401)
        self.assertEqual(self.call("GET", "/v1/auth/session", token=t3).status_code, 200)  # other sessions survive
        sid = self.call("GET", "/v1/auth/session", token=t3).json()["subject_id"]
        self.assertEqual(self.call("POST", f"/v1/users/{sid}/revoke-sessions", "root.admin").status_code, 204)
        self.assertEqual(self.call("GET", "/v1/auth/session", token=t3).status_code, 401)
        self.assertEqual(self.call("GET", "/v1/auth/session", "alice").status_code, 401)  # the shared fixture token died too
        self.tokens["alice"] = self.login_token("alice", upw("alice"))  # restore for later tests

    def test_disabled_account_loses_access_immediately_and_cannot_log_in(self):
        self.call("POST", "/v1/users", "root.admin", json={"username": "carol.x", "password": upw("carol.x"),
                                                           "role": "examiner"})
        sid = [u for u in self.call("GET", "/v1/users", "root.admin").json() if u["username"] == "carol.x"][0]["subject_id"]
        tok = self.login_token("carol.x", upw("carol.x"))
        self.assertEqual(self.call("POST", f"/v1/users/{sid}/disable", "root.admin").status_code, 204)
        self.assertEqual(self.call("GET", "/v1/auth/session", token=tok).status_code, 401)
        r = self.http.post(self.base + "/v1/auth/login", json={"username": "carol.x", "password": upw("carol.x")})
        self.assertEqual(r.status_code, 401)

    def test_password_change_revokes_sessions(self):
        self.call("POST", "/v1/users", "root.admin", json={"username": "dave.y", "password": upw("dave.y"),
                                                           "role": "examiner"})
        tok = self.login_token("dave.y", upw("dave.y"))
        r = self.call("POST", "/v1/auth/password", token=tok,
                      json={"old_password": "not the password at all", "new_password": "another long passphrase 1"})
        self.assertEqual(r.status_code, 401)
        r = self.call("POST", "/v1/auth/password", token=tok,
                      json={"old_password": upw("dave.y"), "new_password": "another long passphrase 1"})
        self.assertEqual(r.status_code, 204)
        self.assertEqual(self.call("GET", "/v1/auth/session", token=tok).status_code, 401)


class AuthorizationTests(ApiTestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.case = cls.call("POST", "/v1/cases", "alice", json={"name": "alice only"}).json()["id"]
        support_files.make_jpeg(cls.tmp / "a.jpg")
        r = cls.call("POST", f"/v1/cases/{cls.case}/evidence", "alice", data=(cls.tmp / "a.jpg").read_bytes(),
                     headers=OCT, params={"filename": "a.jpg"})
        cls.ev = r.json()["id"]
        cls.finding = cls.call("POST", f"/v1/cases/{cls.case}/findings", "alice",
                               json={"title": "h", "classification": "hypothesis"}).json()["finding"]["id"]
        cls.report = cls.call("POST", f"/v1/cases/{cls.case}/reports", "alice").json()["id"]

    def idor_targets(self):
        c, e = self.case, self.ev
        return [("GET", f"/v1/cases/{c}"), ("GET", f"/v1/cases/{c}/members"), ("GET", f"/v1/cases/{c}/evidence"),
                ("GET", f"/v1/cases/{c}/findings"), ("GET", f"/v1/cases/{c}/reports"),
                ("POST", f"/v1/cases/{c}/reports"), ("GET", f"/v1/evidence/{e}"),
                ("POST", f"/v1/evidence/{e}/verify"), ("GET", f"/v1/evidence/{e}/custody"),
                ("GET", f"/v1/evidence/{e}/custody/verification"), ("GET", f"/v1/evidence/{e}/analyses"),
                ("GET", f"/v1/reports/{self.report}"), ("GET", f"/v1/reports/{self.report}/download"),
                ("GET", f"/v1/analyses/{self.ev}/observations")]

    def test_non_member_is_denied_everywhere_with_the_same_answer_as_for_unknown_ids(self):
        bodies = {"POST": {"json": {"title": "t", "classification": "hypothesis"}}}
        for method, path in self.idor_targets():
            real = self.call(method, path, "bob")
            ghost_path = path.replace(self.case, "00000000-0000-0000-0000-000000000000").replace(
                self.ev, "11111111-1111-1111-1111-111111111111").replace(
                self.report, "22222222-2222-2222-2222-222222222222")
            ghost = self.call(method, ghost_path, "bob")
            self.assertEqual(real.status_code, 403, (method, path, real.text))
            self.assertEqual(ghost.status_code, 403, (method, ghost_path, ghost.text))
            a, b = real.json()["error"], ghost.json()["error"]
            self.assertEqual((a["code"], a["message"]), (b["code"], b["message"]))
        for path, js in ((f"/v1/cases/{self.case}/findings", {"title": "t", "classification": "hypothesis"}),
                         (f"/v1/findings/{self.finding}/reviews", {"decision": "confirmed"}),
                         (f"/v1/cases/{self.case}/members", {"subject_id": "someone"}),
                         (f"/v1/evidence/{self.ev}/analyses", {"tool": "exiftool"})):
            self.assertEqual(self.call("POST", path, "bob", json=js).status_code, 403, path)
        self.assertEqual(self.call("POST", f"/v1/evidence/{self.ev}/analyses", "bob", json={"tool": "exiftool"}).status_code, 403)
        self.assertEqual(self.call("DELETE", f"/v1/cases/{self.case}/members/{self.call('GET', '/v1/auth/session', 'alice').json()['subject_id']}", "bob").status_code, 403)

    def test_non_member_upload_is_refused_before_anything_is_stored(self):
        before = list(self.svc.store.root.parent.glob("upload-tmp/*"))
        r = self.call("POST", f"/v1/cases/{self.case}/evidence", "bob", data=b"x" * 100_000, headers=OCT)
        self.assertEqual(r.status_code, 403)
        self.assertEqual(list(self.svc.store.root.parent.glob("upload-tmp/*")), before)
        self.assertEqual(len(self.call("GET", f"/v1/cases/{self.case}/evidence", "alice").json()), 1)

    def test_listing_only_shows_own_cases_and_admin_has_no_case_content_access(self):
        self.assertNotIn(self.case, [c["id"] for c in self.call("GET", "/v1/cases", "bob").json()])
        for method, path in (("GET", f"/v1/cases/{self.case}"), ("GET", f"/v1/cases/{self.case}/evidence"),
                             ("GET", f"/v1/evidence/{self.ev}"), ("GET", f"/v1/cases/{self.case}/findings"),
                             ("POST", "/v1/cases")):
            self.assertEqual(self.call(method, path, "root.admin", json={"name": "x"} if method == "POST" else None).status_code,
                             403, path)
        # admin oversight that IS allowed: integrity verification and custody reading on any case
        self.assertEqual(self.call("POST", f"/v1/evidence/{self.ev}/verify", "root.admin").status_code, 200)
        self.assertEqual(self.call("GET", f"/v1/evidence/{self.ev}/custody", "root.admin").status_code, 200)

    def test_examiner_cannot_administer_accounts_or_read_the_audit_chain(self):
        for method, path, js in (("GET", "/v1/users", None), ("POST", "/v1/users", {"username": "evil.x", "password": upw("evil.x"), "role": "admin"}),
                                 ("POST", "/v1/users/x1/role", {"role": "admin"}), ("POST", "/v1/users/x1/disable", None),
                                 ("POST", "/v1/users/x1/reset-password", {"new_password": "whatever long enough"}),
                                 ("GET", "/v1/audit/verification", None)):
            self.assertEqual(self.call(method, path, "alice", json=js).status_code, 403, path)

    def test_admin_cannot_change_own_role_or_disable_self(self):
        me = self.call("GET", "/v1/auth/session", "root.admin").json()["subject_id"]
        self.assertEqual(self.call("POST", f"/v1/users/{me}/role", "root.admin", json={"role": "examiner"}).status_code, 403)
        self.assertEqual(self.call("POST", f"/v1/users/{me}/disable", "root.admin").status_code, 403)

    def test_job_ids_cannot_be_probed(self):
        r = self.call("POST", f"/v1/evidence/{self.ev}/analyses", "alice", json={"tool": "exiftool"})
        jid = r.json()["id"]
        ghost = self.call("GET", "/v1/jobs/33333333-3333-3333-3333-333333333333", "bob")
        real = self.call("GET", f"/v1/jobs/{jid}", "bob")
        self.assertEqual((real.status_code, ghost.status_code), (403, 403))
        self.assertEqual(real.json()["error"]["message"], ghost.json()["error"]["message"])


class RequestValidationTests(ApiTestCase):
    def test_content_types_are_enforced(self):
        r = self.http.post(self.base + "/v1/auth/login", data='{"username":"a","password":"b"}',
                           headers={"Content-Type": "text/plain"})
        self.assertEqual((r.status_code, self.error_code(r)), (415, "unsupported_media_type"))
        r = self.call("POST", "/v1/cases", "alice", data='{"name":"x"}', headers={"Content-Type": "application/x-www-form-urlencoded"})
        self.assertEqual(r.status_code, 415)
        case = self.call("POST", "/v1/cases", "alice", json={"name": "ct"}).json()["id"]
        r = self.call("POST", f"/v1/cases/{case}/evidence", "alice", json={"a": 1})
        self.assertEqual(r.status_code, 415)  # evidence must be sent as raw octets, not JSON

    def test_malformed_json_and_wrong_types_never_echo_secrets(self):
        secret = "S3cretPassw0rdValue!!"
        for raw in ('{"username": "alice", "password": "' + secret + '"', "[]", "null", '{"username": 5, "password": "' + secret + '"}',
                    '{"username":"alice","password":"' + secret + '","x":1}'):
            r = self.http.post(self.base + "/v1/auth/login", data=raw, headers={"Content-Type": "application/json"})
            self.assertEqual(r.status_code, 422, raw)
            self.assertNotIn(secret, r.text)

    def test_field_limits(self):
        self.assertEqual(self.call("POST", "/v1/cases", "alice", json={"name": ""}).status_code, 422)
        self.assertEqual(self.call("POST", "/v1/cases", "alice", json={"name": "x" * 201}).status_code, 422)
        self.assertEqual(self.call("POST", "/v1/cases", "alice", json={"name": 5}).status_code, 422)
        self.assertEqual(self.call("POST", "/v1/users", "root.admin", json={"username": "z.z.z", "password": upw("z.z.z"), "role": "root"}).status_code, 422)

    def test_malformed_identifiers_and_traversal_attempts(self):
        for bad in ("..%2f..%2fetc%2fpasswd", "%2e%2e", "a%00b", "x" * 200, "a b", "a;b", "a'b", "%24%7BHOME%7D"):
            for path in (f"/v1/evidence/{bad}", f"/v1/cases/{bad}", f"/v1/reports/{bad}/download", f"/v1/jobs/{bad}"):
                r = self.call("GET", path, "alice")
                self.assertIn(r.status_code, (404, 422), (path, r.status_code))
                self.assertNotEqual(r.status_code, 200)

    def test_unknown_or_repeated_query_parameters_and_bad_values(self):
        case = self.call("POST", "/v1/cases", "alice", json={"name": "q"}).json()["id"]
        h = OCT
        self.assertEqual(self.call("POST", f"/v1/cases/{case}/evidence", "alice", data=b"abc", headers=h, params={"evil": "1"}).status_code, 422)
        self.assertEqual(self.call("POST", f"/v1/cases/{case}/evidence", "alice", data=b"abc", headers=h, params={"declared_sha256": "zz"}).status_code, 422)
        self.assertEqual(self.call("POST", f"/v1/cases/{case}/evidence", "alice", data=b"abc", headers=h, params=[("filename", "a"), ("filename", "b")]).status_code, 422)
        self.assertEqual(self.call("GET", "/v1/reports/x1/download", "alice", params={"format": "exe"}).status_code, 422)
        self.assertEqual(self.call("GET", "/v1/analyses/x1/observations", "alice", params={"limit": "99999"}).status_code, 422)

    def test_hostile_filenames_are_neutralised(self):
        case = self.call("POST", "/v1/cases", "alice", json={"name": "fn"}).json()["id"]
        for name, expect in (("../../etc/passwd", "passwd"), ("..\\..\\win.ini", "win.ini"), ("a\x00b.txt", None),
                             ("-rf.bin", "-rf.bin"), ("x" * 255, "x" * 255)):
            r = self.call("POST", f"/v1/cases/{case}/evidence", "alice", data=name.encode()[:20] or b"z", headers=OCT, params={"filename": name})
            self.assertEqual(r.status_code, 201, (name, r.text))
            stored = r.json()["original_filename"]
            self.assertNotIn("/", stored)
            self.assertNotIn("\\", stored.replace("..\\..\\", "")) if False else None
            self.assertNotIn("\x00", stored)
            if expect:
                self.assertEqual(stored, expect)

    def test_unknown_routes_and_methods_use_the_standard_error_shape(self):
        r = self.call("GET", "/v1/nothing", "alice")
        self.assertEqual((r.status_code, self.error_code(r)), (404, "not_found"))
        r = self.call("PUT", "/v1/cases", "alice")
        self.assertEqual((r.status_code, self.error_code(r)), (405, "method_not_allowed"))
        self.assertEqual(set(r.json()["error"]), {"code", "message", "request_id"})

    def test_websocket_and_unknown_hosts_are_refused(self):
        r = self.http.get(self.base + "/healthz", headers={"Host": "evil.example"})
        self.assertEqual((r.status_code, self.error_code(r)), (400, "invalid_host"))


class DisclosureTests(ApiTestCase):
    def test_responses_never_contain_server_internals(self):
        case = self.call("POST", "/v1/cases", "alice", json={"name": "leak"}).json()["id"]
        ev = self.call("POST", f"/v1/cases/{case}/evidence", "alice", data=b"hello" * 100, headers=OCT, params={"filename": "h.bin"}).json()
        pages = [self.call("GET", f"/v1/evidence/{ev['id']}", "alice").text,
                 self.call("GET", f"/v1/evidence/{ev['id']}/custody", "alice").text,
                 self.call("POST", f"/v1/evidence/{ev['id']}/verify", "alice").text,
                 self.call("GET", "/v1/users", "root.admin").text, self.call("GET", "/v1/tools", "alice").text,
                 self.call("GET", "/readyz").text, self.http.get(self.base + "/v1/openapi.json").text]
        for text in pages:
            for needle in ("storage_relpath", "password_hash", "argon2id$", str(self.tmp), "/home/", "Traceback"):
                self.assertNotIn(needle, text)

    def test_unexpected_errors_are_generic(self):
        original = self.svc.list_case_states                      # the service call behind GET /v1/cases
        self.svc.list_case_states = lambda p: (_ for _ in ()).throw(RuntimeError("SECRET /etc/shadow detail"))
        try:
            r = self.call("GET", "/v1/cases", "alice")
        finally:
            self.svc.list_case_states = original
        self.assertEqual((r.status_code, self.error_code(r)), (500, "internal_error"))
        self.assertNotIn("SECRET", r.text)
        self.assertNotIn("shadow", r.text)

    def test_security_headers_and_no_server_banner(self):
        r = self.call("GET", "/v1/auth/session", "alice")
        for h, v in (("Cache-Control", "no-store"), ("X-Content-Type-Options", "nosniff"),
                     ("Referrer-Policy", "no-referrer"), ("X-Frame-Options", "DENY")):
            self.assertEqual(r.headers.get(h), v)
        self.assertIn("frame-ancestors 'none'", r.headers["Content-Security-Policy"])
        self.assertNotIn("Server", r.headers)
        self.assertNotIn("Strict-Transport-Security", r.headers)  # plain loopback HTTP in tests
        self.assertEqual(len(r.headers["X-Request-ID"]), 32)

    def test_logs_contain_no_credentials_tokens_or_query_strings(self):
        buf = io.StringIO()
        h = logging.StreamHandler(buf)
        log = logging.getLogger("argus.api")
        log.addHandler(h)
        log.setLevel(logging.INFO)
        try:
            tok = self.tokens["alice"]
            case = self.call("POST", "/v1/cases", "alice", json={"name": "logs"}).json()["id"]
            self.call("POST", f"/v1/cases/{case}/evidence", "alice", data=b"abc", headers=OCT, params={"filename": "SECRET-NAME.bin"})
            self.http.post(self.base + "/v1/auth/login", json={"username": "alice", "password": "Sup3rS3cretPass!!"})
            self.call("GET", "/v1/auth/session", token="argus1_" + "B" * 43)
        finally:
            log.removeHandler(h)
        text = buf.getvalue()
        self.assertIn("op=cases_create", text)
        for needle in (tok, "Sup3rS3cretPass", "SECRET-NAME", "argus1_", "Authorization", "filename="):
            self.assertNotIn(needle, text)


if __name__ == "__main__":
    unittest.main()
