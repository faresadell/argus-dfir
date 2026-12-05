"""Second factor (TOTP + recovery codes) and OpenID Connect single sign-on through the REAL HTTP API. An ephemeral MFA key and a loopback
test provider (tests/support_oidc.py) are used: this proves the protocol handling, NOT interoperability with a named identity provider.
Tests run in name order on one server."""
import os
import sys
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from support_api import ApiTestCase, upw  # noqa: E402


class Now:
    """Login clock: tests step it forward 30 s so each code falls in a fresh TOTP step (a step is accepted only once)."""
    def __init__(self):
        self.offset = timedelta(0)

    def __call__(self):
        return datetime.now(timezone.utc) + self.offset

    def step(self):
        self.offset += timedelta(seconds=31)


NOW = Now()


class MfaSsoApi(ApiTestCase):
    @classmethod
    def make_api_service(cls):
        from argus_core.mfa import SecretBox
        from argus_core.passwords import Argon2idHasher, Argon2Params
        from argus_core.service import EvidenceService
        from argus_core.session_auth import PasswordSessionAuthenticator
        hasher = Argon2idHasher(Argon2Params(64, 1, 1), production=False)
        box = SecretBox(os.urandom(32))
        svc = EvidenceService.open(cls.tmp / "data", lambda repo: PasswordSessionAuthenticator(repo, hasher=hasher, now=NOW, mfa_box=box,
                                                                                               max_failures=20),
                                   inprocess_analysis=False)
        import support_oidc
        from argus_core.oidc import OidcClient, OidcSettings
        cls.idp = support_oidc.FakeIdP()
        from argus_api.oidc_http import fetch_json
        svc.oidc = OidcClient(OidcSettings(cls.idp.issuer, cls.idp.CLIENT_ID, "http://127.0.0.1/auth/oidc/callback",
                                           cls.idp.CLIENT_SECRET, name="Test IdP", allow_http_loopback=True), fetch_json)
        return svc

    @classmethod
    def tearDownClass(cls):
        cls.idp.stop()
        super().tearDownClass()

    def login(self, user, pw, otp=None):
        body = {"username": user, "password": pw}
        if otp is not None:
            body["otp"] = otp
        return self.http.post(self.base + "/v1/auth/login", json=body)

    def code(self, offset_s=0):
        from argus_core import mfa as M
        return M.totp(type(self).secret, NOW().timestamp() + offset_s)

    # ---- second factor ---------------------------------------------------------------------------------------------------------------
    def test_01_enrol_needs_password_and_secret_is_shown_once(self):
        self.assertEqual(self.call("GET", "/v1/auth/mfa", "alice").json(), {"status": "none", "since": None, "configured": True,
                                                                          "recovery_codes_left": 0})
        r = self.call("POST", "/v1/auth/mfa/enroll", "alice", json={"password": "wrong password here"})
        self.assertEqual(r.status_code, 422, r.text)                      # 422, not 401: the session stays valid
        self.assertEqual(self.call("GET", "/v1/auth/session", "alice").status_code, 200)
        r = self.call("POST", "/v1/auth/mfa/enroll", "alice", json={"password": upw("alice")})
        self.assertEqual(r.status_code, 200, r.text)
        type(self).secret = r.json()["secret"]
        self.assertIn("otpauth://totp/ARGUS%3Aalice", r.json()["otpauth_uri"])
        self.assertEqual(self.call("GET", "/v1/auth/mfa", "alice").json()["status"], "pending")
        rows = self.svc.repo._fetchall("SELECT secret_enc FROM auth_mfa_events WHERE action='enroll'")
        self.assertTrue(rows and all(type(self).secret not in r[0] for r in rows))   # stored sealed only
        # pending enrolment does not change sign-in yet
        self.assertEqual(self.login("alice", upw("alice")).status_code, 200)

    def test_02_activation_needs_a_valid_code_and_ends_sessions(self):
        r = self.call("POST", "/v1/auth/mfa/activate", "alice", json={"code": "000000" if self.code() != "000000" else "111111"})
        self.assertEqual(r.status_code, 422, r.text)
        NOW.step()
        r = self.call("POST", "/v1/auth/mfa/activate", "alice", json={"code": self.code()})
        self.assertEqual(r.status_code, 200, r.text)
        codes = r.json()["recovery_codes"]
        self.assertEqual(len(codes), 10)
        type(self).recovery = codes
        self.assertEqual(self.call("GET", "/v1/auth/session", "alice").status_code, 401)   # every session ended
        acts = [e["action"] for e in self.call("GET", "/v1/audit/events", "root.admin").json()]
        for a in ("user_mfa_enrolment_started", "user_mfa_activated", "user_sessions_revoked"):
            self.assertIn(a, acts)
        blob = str(self.call("GET", "/v1/audit/events", "root.admin").json())
        self.assertNotIn(type(self).secret, blob)
        self.assertNotIn(codes[0], blob)

    def test_03_login_needs_the_code_and_refuses_replay(self):
        r = self.login("alice", upw("alice"))
        self.assertEqual((r.status_code, r.json()["error"]["code"]), (401, "mfa_required"))
        r = self.login("alice", "not the password at all", otp=self.code())
        self.assertEqual(r.json()["error"]["code"], "invalid_credentials")       # a code never rescues a wrong password
        NOW.step()
        c = self.code()
        r = self.login("alice", upw("alice"), otp=c)
        self.assertEqual(r.status_code, 200, r.text)
        type(self).tokens["alice"] = r.json()["token"]
        r = self.login("alice", upw("alice"), otp=c)
        self.assertEqual((r.status_code, r.json()["error"]["code"]), (401, "invalid_credentials"))   # same step again: replay refused
        NOW.step()
        r = self.login("alice", upw("alice"), otp="123456" if self.code() != "123456" else "654321")
        self.assertEqual(r.json()["error"]["code"], "invalid_credentials")
        self.assertEqual(self.call("GET", "/v1/auth/mfa", "alice").json()["status"], "active")

    def test_04_recovery_code_is_single_use(self):
        rc = type(self).recovery[0]
        r = self.login("alice", upw("alice"), otp=rc.upper())
        self.assertEqual(r.status_code, 200, r.text)
        type(self).tokens["alice"] = r.json()["token"]
        self.assertEqual(self.login("alice", upw("alice"), otp=rc).status_code, 401)
        self.assertEqual(self.call("GET", "/v1/auth/mfa", "alice").json()["recovery_codes_left"], 9)
        self.assertIn("user_mfa_recovery_code_used", [e["action"] for e in self.call("GET", "/v1/audit/events", "root.admin").json()])

    def test_05_admin_sees_status_and_resets_a_lost_device(self):
        users = {u["username"]: u for u in self.call("GET", "/v1/users", "root.admin").json()}
        self.assertEqual((users["alice"]["mfa"], users["bob"]["mfa"]), ("active", "none"))
        sid = users["alice"]["subject_id"]
        self.assertEqual(self.call("POST", f"/v1/users/{sid}/mfa/reset", "bob").status_code, 403)
        admin_sid = users["root.admin"]["subject_id"]
        self.assertEqual(self.call("POST", f"/v1/users/{admin_sid}/mfa/reset", "root.admin").status_code, 403)   # not on yourself
        self.assertEqual(self.call("POST", f"/v1/users/{sid}/mfa/reset", "root.admin").status_code, 204)
        self.assertEqual(self.call("GET", "/v1/auth/session", "alice").status_code, 401)
        r = self.login("alice", upw("alice"))
        self.assertEqual(r.status_code, 200, r.text)                           # password alone again
        type(self).tokens["alice"] = r.json()["token"]

    def test_06_self_disable_needs_password_and_code(self):
        self.assertEqual(self.call("POST", "/v1/auth/mfa/enroll", "bob", json={"password": upw("bob")}).status_code, 200)
        type(self).secret = self.svc.authenticator.mfa_box.open(
            self.call("GET", "/v1/auth/session", "bob").json()["subject_id"],
            self.svc.repo.mfa_state(self.call("GET", "/v1/auth/session", "bob").json()["subject_id"])["secret_enc"])
        NOW.step()
        self.assertEqual(self.call("POST", "/v1/auth/mfa/activate", "bob", json={"code": self.code()}).status_code, 200)
        NOW.step()
        r = self.login("bob", upw("bob"), otp=self.code())
        type(self).tokens["bob"] = r.json()["token"]
        r = self.call("POST", "/v1/auth/mfa/disable", "bob", json={"password": upw("bob"), "code": "000000"})
        self.assertEqual(r.status_code, 422, r.text)
        NOW.step()
        r = self.call("POST", "/v1/auth/mfa/disable", "bob", json={"password": upw("bob"), "code": self.code()})
        self.assertEqual(r.status_code, 204, r.text)
        self.assertEqual(self.call("GET", "/v1/auth/session", "bob").status_code, 401)   # disabling also ends every session
        r = self.login("bob", upw("bob"))
        self.assertEqual(r.status_code, 200)
        type(self).tokens["bob"] = r.json()["token"]

    def test_07_fail_closed_without_the_key(self):
        auth = self.svc.authenticator
        box, auth.mfa_box = auth.mfa_box, None
        try:
            sid = self.call("GET", "/v1/auth/session", "root.admin").json()["subject_id"]
            r = self.call("POST", "/v1/auth/mfa/enroll", "root.admin", json={"password": "correct horse battery staple"})
            self.assertEqual(r.status_code, 422)
            self.assertIn("not configured", r.json()["error"]["message"])
            self.assertEqual(self.call("GET", "/v1/auth/mfa", "root.admin").json()["configured"], False)
            # an account WITH an active factor cannot sign in while the key is missing, even with a valid code
            auth.mfa_box = box
            self.assertEqual(self.call("POST", "/v1/auth/mfa/enroll", "root.admin", json={"password": "correct horse battery staple"}).status_code, 200)
            type(self).secret = box.open(sid, self.svc.repo.mfa_state(sid)["secret_enc"])
            NOW.step()
            self.assertEqual(self.call("POST", "/v1/auth/mfa/activate", "root.admin", json={"code": self.code()}).status_code, 200)
            auth.mfa_box = None
            NOW.step()
            r = self.login("root.admin", "correct horse battery staple", otp=self.code())
            self.assertEqual(r.json()["error"]["code"], "invalid_credentials")
        finally:
            auth.mfa_box = box
        NOW.step()
        r = self.login("root.admin", "correct horse battery staple", otp=self.code())
        self.assertEqual(r.status_code, 200, r.text)
        type(self).tokens["root.admin"] = r.json()["token"]

    # ---- single sign-on --------------------------------------------------------------------------------------------------------------
    def _sso(self, sub, **override):
        r = self.http.post(self.base + "/v1/auth/oidc/start")
        self.assertEqual(r.status_code, 200, r.text)
        code, state = self.idp.authorize(r.json()["authorization_url"], sub, **override)
        return self.http.post(self.base + "/v1/auth/oidc/callback", json={"code": code, "state": state}), state

    def test_10_config_is_public(self):
        r = self.http.get(self.base + "/v1/auth/oidc/config")
        self.assertEqual(r.json(), {"enabled": True, "name": "Test IdP", "issuer": self.idp.issuer, "requires_provider_mfa": False})

    def test_11_unlinked_identity_is_refused(self):
        r, _ = self._sso("idp-user-alice")
        self.assertEqual((r.status_code, r.json()["error"]["code"]), (401, "sso_failed"))
        self.assertIn("not linked", r.json()["error"]["message"])

    def test_12_admin_links_and_sso_signs_in_with_local_roles(self):
        users = {u["username"]: u for u in self.call("GET", "/v1/users", "root.admin").json()}
        sid = users["alice"]["subject_id"]
        self.assertEqual(self.call("POST", f"/v1/users/{sid}/identities", "bob", json={"external_subject": "idp-user-alice"}).status_code, 403)
        r = self.call("POST", f"/v1/users/{sid}/identities", "root.admin", json={"external_subject": "idp-user-alice"})
        self.assertEqual(r.status_code, 201, r.text)
        type(self).identity_id = r.json()["id"]
        self.assertEqual(r.json()["issuer"], self.idp.issuer)
        r2 = self.call("POST", f"/v1/users/{users['bob']['subject_id']}/identities", "root.admin", json={"external_subject": "idp-user-alice"})
        self.assertEqual(r2.status_code, 422)                                   # one identity, one account
        r, _ = self._sso("idp-user-alice", claims={"roles": ["admin"], "groups": ["argus-admins"]})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual((r.json()["user"]["username"], r.json()["user"]["roles"]), ("alice", ["examiner"]))   # claims never grant roles
        tok = r.json()["token"]
        self.assertEqual(self.http.get(self.base + "/v1/auth/session", headers={"Authorization": f"Bearer {tok}"}).status_code, 200)
        req = self.idp.token_requests[-1]
        self.assertTrue(req["auth"].startswith("Basic ") and len(req["form"]["code_verifier"]) >= 43)

    def test_13_state_is_single_use(self):
        r = self.http.post(self.base + "/v1/auth/oidc/start")
        code, state = self.idp.authorize(r.json()["authorization_url"], "idp-user-alice")
        self.assertEqual(self.http.post(self.base + "/v1/auth/oidc/callback", json={"code": code, "state": state}).status_code, 200)
        code2, _ = self.idp.authorize(r.json()["authorization_url"], "idp-user-alice")
        r2 = self.http.post(self.base + "/v1/auth/oidc/callback", json={"code": code2, "state": state})
        self.assertEqual(r2.status_code, 401)
        self.assertIn("already used", r2.json()["error"]["message"])
        r3 = self.http.post(self.base + "/v1/auth/oidc/callback", json={"code": code2, "state": "made-up-state"})
        self.assertEqual(r3.status_code, 401)

    def test_14_bad_id_tokens_are_refused(self):
        from cryptography.hazmat.primitives.asymmetric import rsa
        now = int(time.time())
        cases = {
            "wrong audience": {"claims": {"aud": "someone-else"}},
            "wrong issuer": {"claims": {"iss": "https://evil.example"}},
            "expired": {"claims": {"exp": now - 3600, "iat": now - 7200}},
            "issued in the future": {"claims": {"iat": now + 3600}},
            "wrong nonce": {"claims": {"nonce": "x" * 32}},
            "alg none": {"header": {"alg": "none"}},
            "hmac": {"header": {"alg": "HS256"}},
            "unknown key": {"header": {"kid": "other"}},
            "forged signature": {"sign_with": rsa.generate_private_key(public_exponent=65537, key_size=2048)},
            "several audiences without azp": {"claims": {"aud": [self.idp.CLIENT_ID, "other"]}},
        }
        for name, override in cases.items():
            r, _ = self._sso("idp-user-alice", **override)
            self.assertEqual(r.status_code, 401, f"{name}: {r.text}")
            self.assertEqual(r.json()["error"]["code"], "sso_failed", name)

    def test_15_provider_mfa_can_be_required(self):
        s = self.svc.oidc.s
        import dataclasses
        self.svc.oidc.s = dataclasses.replace(s, require_mfa=True)
        try:
            r, _ = self._sso("idp-user-alice")
            self.assertEqual(r.status_code, 401)
            self.assertIn("multi-factor", r.json()["error"]["message"])
            r, _ = self._sso("idp-user-alice", claims={"amr": ["pwd", "mfa"]})
            self.assertEqual(r.status_code, 200, r.text)
        finally:
            self.svc.oidc.s = s

    def test_16_unlinking_and_disabling_stop_sso(self):
        users = {u["username"]: u for u in self.call("GET", "/v1/users", "root.admin").json()}
        sid = users["alice"]["subject_id"]
        self.assertEqual(self.call("POST", f"/v1/users/{sid}/disable", "root.admin").status_code, 204)
        r, _ = self._sso("idp-user-alice")
        self.assertEqual(r.status_code, 401)
        self.assertEqual(self.call("POST", f"/v1/users/{sid}/enable", "root.admin").status_code, 204)
        self.assertEqual(self._sso("idp-user-alice")[0].status_code, 200)
        self.assertEqual(self.call("POST", f"/v1/identities/{self.identity_id}/unlink", "root.admin").status_code, 204)
        self.assertEqual(self._sso("idp-user-alice")[0].status_code, 401)
        ids = self.call("GET", f"/v1/users/{sid}/identities", "root.admin").json()
        self.assertTrue(ids[0]["revoked_at"])
        acts = [e["action"] for e in self.call("GET", "/v1/audit/events", "root.admin").json()]
        self.assertIn("user_external_identity_linked", acts)
        self.assertIn("user_external_identity_unlinked", acts)


class Settings(unittest.TestCase):
    def test_half_configured_or_insecure_settings_are_refused(self):
        from argus_core.errors import ConfigError
        from argus_core.oidc import OidcSettings
        rd = lambda p, w: "s"                    # noqa: E731
        self.assertIsNone(OidcSettings.from_env({}, "production", rd))
        with self.assertRaises(ConfigError):
            OidcSettings.from_env({"ARGUS_OIDC_ISSUER": "https://idp.example"}, "development", rd)
        base = {"ARGUS_OIDC_ISSUER": "http://idp.example", "ARGUS_OIDC_CLIENT_ID": "c", "ARGUS_OIDC_REDIRECT_URI": "https://a/cb"}
        with self.assertRaises(ConfigError):
            OidcSettings.from_env(base, "development", rd)                          # http issuer
        with self.assertRaises(ConfigError):
            OidcSettings.from_env({**base, "ARGUS_OIDC_ISSUER": "http://127.0.0.1:9", "ARGUS_OIDC_ALLOW_HTTP_LOOPBACK": "1"}, "production", rd)
        with self.assertRaises(ConfigError):
            OidcSettings.from_env({**base, "ARGUS_OIDC_ISSUER": "https://idp.example", "ARGUS_OIDC_SCOPES": "email"}, "development", rd)
        s = OidcSettings.from_env({**base, "ARGUS_OIDC_ISSUER": "https://idp.example/", "ARGUS_OIDC_CLIENT_SECRET_FILE": "/x"}, "production", rd)
        self.assertEqual(s.issuer, "https://idp.example")
        self.assertNotIn("client_secret='s'", repr(s))


if __name__ == "__main__":
    unittest.main()
