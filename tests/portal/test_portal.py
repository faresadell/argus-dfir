"""Ravnir Portal: sign-up and email activation, no account enumeration, CSRF/Origin checks, rate limits, the automatic trial
licence (signed with a trial-only key that cannot sign a paid plan), password reset, and the admin dashboard (second factor,
no code replay, audited actions, append-only audit log)."""
import email
import json
import os
import re
import sqlite3
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "packages" / "core"), str(ROOT / "services" / "portal")]
from argus_core import licensing, mfa
from argus_core.errors import ValidationError
from argus_core.passwords import Argon2idHasher, Argon2Params
from argus_portal.app import Portal, create_app
from argus_portal.mail import OutboxMailer
from argus_portal.store import Store
from argus_portal.trials import TrialIssuer
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)
from starlette.testclient import TestClient

BASE = "http://testserver"
ORIGIN = {"origin": BASE}
PW = "Correct-horse-battery-9"
NOW = datetime(2027, 1, 10, 9, 0, 0, tzinfo=timezone.utc)
FILES = [{"name": "ravnir-linux-x64.tar.gz", "platform": "Linux x64", "url": "https://downloads.example.invalid/r.tgz",
          "sha256": "0" * 64}]


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.outbox = os.path.join(self.tmp.name, "outbox")
        self.store = Store(":memory:", clock=lambda: NOW)
        self.addCleanup(self.store.close)
        self.key = Ed25519PrivateKey.generate()
        self.box = mfa.SecretBox(os.urandom(32))
        self.wall = [NOW.timestamp()]
        self.p = Portal(store=self.store, mailer=OutboxMailer(self.outbox), issuer=TrialIssuer(self.key, "trial-test"),
                        mfa_box=self.box, base_url=BASE, site_url="https://ravnir.example", secure_cookies=False, files=FILES,
                        hasher=Argon2idHasher(Argon2Params(memory_kib=64, iterations=1, lanes=1), production=False),
                        wall=lambda: self.wall[0])
        self.c = self.client()

    def client(self):
        return TestClient(create_app(self.p), base_url=BASE, follow_redirects=False)

    # ---- helpers -----------------------------------------------------------------------------------------------------------------
    def mails(self):
        out = []
        if not os.path.isdir(self.outbox):
            return out
        for n in sorted(os.listdir(self.outbox)):
            with open(os.path.join(self.outbox, n), "rb") as f:
                out.append(email.message_from_bytes(f.read()))
        return out

    def text(self, msg):
        for part in msg.walk():
            if part.get_content_type() == "text/plain":
                return part.get_payload(decode=True).decode()
        return ""

    def link(self, msg, path):
        m = re.search(re.escape(BASE + path) + r"\?token=([A-Za-z0-9_\-]+)", self.text(msg))
        self.assertIsNotNone(m, self.text(msg))
        return m.group(1)

    def signup(self, c=None, mail="ana@example.com", **over):
        form = {"name": "Ana Silva", "email": mail, "company": "Acme DFIR", "country": "Germany", "password": PW,
                "password2": PW, "terms": "1"}
        form.update(over)
        return (c or self.c).post("/signup", data=form, headers=ORIGIN)

    def activate(self, c=None, mail="ana@example.com"):
        self.signup(c, mail)
        tok = self.link(self.mails()[-1], "/verify")
        return (c or self.c).post("/verify", data={"token": tok}, headers=ORIGIN)

    def csrf(self, c, path="/portal"):
        m = re.search(r'name="csrf" value="([^"]+)"', c.get(path).text)
        self.assertIsNotNone(m)
        return m.group(1)

    def admin(self, mail="root@ravnir.example"):
        h = self.p.hasher.hash(PW)
        aid = self.store.create_account(email=mail, name="Root Admin", company="Ravnir", country="Germany", password_hash=h,
                                        role="admin", verified=True)
        secret = mfa.new_secret()
        self.store.set_totp(aid, self.box.seal(aid, secret))
        return aid, secret

    def admin_login(self, c, secret, mail="root@ravnir.example"):
        return c.post("/login", data={"email": mail, "password": PW, "otp": mfa.totp(secret, self.wall[0])}, headers=ORIGIN)


class SignUp(Base):
    def test_signup_sends_activation_and_get_does_not_spend_the_link(self):
        r = self.signup()
        self.assertEqual(r.status_code, 200)
        self.assertIn("Check your email", r.text)
        [m] = self.mails()
        self.assertEqual(m["To"], "ana@example.com")
        self.assertIn("Activate", m["Subject"])
        tok = self.link(m, "/verify")
        # A mail scanner prefetching the link (GET) must not activate the account.
        g = self.c.get(f"/verify?token={tok}")
        self.assertEqual(g.status_code, 200)
        self.assertIsNone(self.store.account_by_email("ana@example.com")["verified_at"])
        r = self.c.post("/verify", data={"token": tok}, headers=ORIGIN)
        self.assertEqual(r.status_code, 303)
        self.assertEqual(r.headers["location"], "/portal?welcome=1")
        self.assertIsNotNone(self.store.account_by_email("ana@example.com")["verified_at"])
        self.assertIn("Welcome", self.c.get("/portal").text)
        # The link works once.
        again = self.client().post("/verify", data={"token": tok}, headers=ORIGIN)
        self.assertEqual(again.status_code, 400)

    def test_no_enumeration_existing_address_gets_same_page_and_a_notice(self):
        first = self.signup()
        other = self.client()
        second = self.signup(other)
        self.assertEqual(first.status_code, second.status_code)
        self.assertEqual(first.text, second.text)
        msgs = self.mails()
        self.assertEqual(len(msgs), 2)
        self.assertIn("already have", msgs[1]["Subject"])
        self.assertEqual(len(self.store.accounts()), 1)

    def test_email_first_start_is_the_same_for_every_address(self):
        self.signup()           # ana@example.com has an account
        a = self.c.post("/start", data={"email": "ana@example.com"}, headers=ORIGIN)
        b = self.c.post("/start", data={"email": "nobody@example.com"}, headers=ORIGIN)
        self.assertEqual((a.status_code, b.status_code), (200, 200))
        norm = lambda r, m: r.text.replace(m, "X")
        self.assertEqual(norm(a, "ana@example.com"), norm(b, "nobody@example.com"))     # no account enumeration
        self.assertIn("Enter your password", a.text)
        self.assertIn("/signup?email=ana@example.com", a.text)
        bad = self.c.post("/start", data={"email": "nope"}, headers=ORIGIN)
        self.assertEqual(bad.status_code, 400)
        self.assertEqual(self.c.post("/start", data={"email": "a@example.com"}).status_code, 403)   # needs same-origin
        self.assertIn("Work email", self.c.get("/start").text)
        self.assertIn('value="new@example.com"', self.c.get("/signup?email=new@example.com").text)
        self.assertNotIn("evil", self.c.get("/signup?email=%22%3E%3Cscript%3Eevil").text)

    def test_validation(self):
        for over, needle in (({"email": "nope"}, "valid email"), ({"password2": "different-Password-1"}, "do not match"),
                             ({"terms": ""}, "terms"), ({"country": "Atlantis"}, "country"), ({"password": "short", "password2": "short"},
                                                                                              "characters")):
            r = self.signup(**over)
            self.assertEqual(r.status_code, 400, over)
            self.assertIn(needle, r.text, over)
        self.assertEqual(self.mails(), [])
        self.assertEqual(self.store.accounts(), [])

    def test_cross_origin_posts_are_refused(self):
        form = {"name": "A", "email": "a@example.com", "company": "C", "country": "Germany", "password": PW, "password2": PW,
                "terms": "1"}
        for path in ("/signup", "/login", "/forgot", "/resend", "/verify", "/reset"):
            r = self.c.post(path, data=form, headers={"origin": "https://evil.example"})
            self.assertEqual(r.status_code, 403, path)
            r = self.c.post(path, data=form)  # neither Origin nor Referer
            self.assertEqual(r.status_code, 403, path)
        self.assertEqual(self.store.accounts(), [])

    def test_signup_rate_limit(self):
        for i in range(5):
            self.assertEqual(self.signup(mail=f"u{i}@example.com").status_code, 200)
        self.assertEqual(self.signup(mail="u9@example.com").status_code, 429)
        self.assertIsNone(self.store.account_by_email("u9@example.com"))

    def test_oversized_form_is_refused(self):
        r = self.c.post("/signup", content=b"name=" + b"a" * 20000, headers={**ORIGIN, "content-type": "application/x-www-form-urlencoded"})
        self.assertEqual(r.status_code, 413)


class SignIn(Base):
    def test_unverified_login_mails_a_new_link(self):
        self.signup()
        r = self.c.post("/login", data={"email": "ana@example.com", "password": PW}, headers=ORIGIN)
        self.assertEqual(r.status_code, 403)
        self.assertIn("Activate your account first", r.text)
        self.assertEqual(len(self.mails()), 2)
        self.assertNotIn("set-cookie", r.headers)

    def test_wrong_password_and_unknown_user_look_the_same(self):
        self.activate(self.client())
        a = self.c.post("/login", data={"email": "ana@example.com", "password": "Wrong-password-123"}, headers=ORIGIN)
        b = self.c.post("/login", data={"email": "nobody@example.com", "password": "Wrong-password-123"}, headers=ORIGIN)
        self.assertEqual((a.status_code, b.status_code), (401, 401))
        self.assertEqual(a.text.replace("ana@example.com", "X"), b.text.replace("nobody@example.com", "X"))

    def test_login_rate_limit_per_email(self):
        self.activate(self.client())
        for _ in range(10):
            self.c.post("/login", data={"email": "ana@example.com", "password": "Wrong-password-123"}, headers=ORIGIN)
        r = self.c.post("/login", data={"email": "ana@example.com", "password": PW}, headers=ORIGIN)
        self.assertEqual(r.status_code, 429)

    def test_login_logout_and_csrf(self):
        self.activate(self.client())
        r = self.c.post("/login", data={"email": "ana@example.com", "password": PW}, headers=ORIGIN)
        self.assertEqual((r.status_code, r.headers["location"]), (303, "/portal"))
        cookie = r.headers["set-cookie"]
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=lax", cookie.replace("Lax", "lax"))
        self.assertEqual(self.c.post("/logout", data={"csrf": "wrong"}).status_code, 403)
        self.assertEqual(self.c.get("/portal").status_code, 200)
        r = self.c.post("/logout", data={"csrf": self.csrf(self.c)})
        self.assertEqual(r.status_code, 303)
        self.assertEqual(self.c.get("/portal").status_code, 303)

    def test_security_headers(self):
        r = self.c.get("/login")
        self.assertIn("default-src 'none'", r.headers["content-security-policy"])
        self.assertIn("frame-ancestors 'none'", r.headers["content-security-policy"])
        self.assertEqual(r.headers["x-frame-options"], "DENY")
        self.assertEqual(r.headers["cache-control"], "no-store")
        self.assertEqual(r.headers["x-content-type-options"], "nosniff")

    def test_password_reset_ends_sessions_and_link_is_single_use(self):
        self.activate()
        self.assertEqual(self.c.get("/portal").status_code, 200)
        other = self.client()
        other.post("/forgot", data={"email": "ana@example.com"}, headers=ORIGIN)
        unknown = other.post("/forgot", data={"email": "ghost@example.com"}, headers=ORIGIN)
        self.assertEqual(unknown.status_code, 200)
        reset_mails = [m for m in self.mails() if "Reset" in m["Subject"]]
        self.assertEqual(len(reset_mails), 1)
        tok = self.link(reset_mails[0], "/reset")
        new = "Another-strong-pass-42"
        r = other.post("/reset", data={"token": tok, "password": new, "password2": new}, headers=ORIGIN)
        self.assertEqual(r.status_code, 303)
        self.assertEqual(self.c.get("/portal").status_code, 303)      # old session ended
        r = other.post("/reset", data={"token": tok, "password": new, "password2": new}, headers=ORIGIN)
        self.assertEqual(r.status_code, 400)
        r = other.post("/login", data={"email": "ana@example.com", "password": new}, headers=ORIGIN)
        self.assertEqual(r.status_code, 303)


class Trial(Base):
    def test_one_self_service_trial_that_verifies_under_the_trial_key(self):
        self.activate()
        self.assertEqual(self.c.post("/portal/trial", data={"csrf": "bad"}).status_code, 403)
        r = self.c.post("/portal/trial", data={"csrf": self.csrf(self.c)})
        self.assertEqual((r.status_code, r.headers["location"]), (303, "/portal?trial=1"))
        [t] = self.store.trials()
        r = self.c.post("/portal/trial", data={"csrf": self.csrf(self.c)})
        self.assertEqual(r.headers["location"], "/portal")
        self.assertEqual(len(self.store.trials()), 1)
        doc = self.c.get(f"/portal/licence/{t['license_id']}")
        self.assertEqual(doc.status_code, 200)
        self.assertIn("attachment", doc.headers["content-disposition"])
        lic = licensing.verify(json.loads(doc.text), {"trial-test": self.key.public_key()})
        self.assertEqual(lic.plan if hasattr(lic, "plan") else lic["plan"], "trial")
        self.assertTrue(any("trial licence" in m["Subject"] for m in self.mails()))
        # Another customer cannot fetch it.
        other = self.client()
        self.activate(other, "bob@example.com")
        self.assertEqual(other.get(f"/portal/licence/{t['license_id']}").status_code, 404)

    def test_trial_key_cannot_sign_a_paid_plan(self):
        payload = {"license_id": "X-1", "customer": "Acme", "plan": "professional", "deployment": "self_hosted",
                   "issued_at": "2027-01-01T00:00:00Z", "not_before": "2027-01-01T00:00:00Z", "not_after": "2027-02-01T00:00:00Z"}
        doc = licensing.sign(payload, self.key, "trial-test")
        with self.assertRaises(ValidationError):
            licensing.verify(doc, {"trial-test": self.key.public_key()})
        with self.assertRaises(ValueError):
            TrialIssuer(self.key, "owner-2027")

    def test_download_is_recorded_and_redirects(self):
        self.activate()
        r = self.c.get("/portal/download/ravnir-linux-x64.tar.gz")
        self.assertEqual((r.status_code, r.headers["location"]), (303, FILES[0]["url"]))
        self.assertEqual(len(self.store.downloads(self.store.account_by_email("ana@example.com")["id"])), 1)
        self.assertEqual(self.c.get("/portal/download/other.exe").status_code, 404)
        self.assertEqual(self.client().get("/portal/download/ravnir-linux-x64.tar.gz").status_code, 303)  # signed out -> login
        self.assertEqual(self.client().get("/portal/download/ravnir-linux-x64.tar.gz").headers["location"], "/login")


class Admin(Base):
    def test_admin_needs_a_second_factor_and_codes_do_not_replay(self):
        _, secret = self.admin()
        r = self.c.post("/login", data={"email": "root@ravnir.example", "password": PW}, headers=ORIGIN)
        self.assertEqual(r.status_code, 200)                 # asks for the code; no session yet
        self.assertIn("authenticator", r.text)
        self.assertNotIn("set-cookie", r.headers)
        r = self.c.post("/login", data={"email": "root@ravnir.example", "password": PW, "otp": "000000"}, headers=ORIGIN)
        self.assertEqual(r.status_code, 401)
        r = self.admin_login(self.c, secret)
        self.assertEqual((r.status_code, r.headers["location"]), (303, "/admin"))
        self.assertEqual(self.c.get("/admin").status_code, 200)
        replay = self.admin_login(self.client(), secret)
        self.assertEqual(replay.status_code, 401)

    def test_customer_gets_403_on_admin_pages(self):
        self.activate()
        for path in ("/admin", "/admin/accounts", "/admin/trials", "/admin/audit"):
            self.assertEqual(self.c.get(path).status_code, 403, path)
        self.assertEqual(self.client().get("/admin").status_code, 303)

    def test_admin_actions_are_audited_and_disable_ends_sessions(self):
        customer = self.client()
        self.activate(customer)
        self.assertEqual(customer.get("/portal").status_code, 200)
        aid = self.store.account_by_email("ana@example.com")["id"]
        _, secret = self.admin()
        self.admin_login(self.c, secret)
        tok = self.csrf(self.c, "/admin")
        self.assertIn("Ana Silva", self.c.get("/admin/accounts?q=acme").text)
        self.assertEqual(self.c.post(f"/admin/accounts/{aid}/disable", data={"csrf": "x"}).status_code, 403)
        r = self.c.post(f"/admin/accounts/{aid}/disable", data={"csrf": tok})
        self.assertEqual(r.status_code, 303)
        self.assertEqual(customer.get("/portal").status_code, 303)               # session ended
        r = customer.post("/login", data={"email": "ana@example.com", "password": PW}, headers=ORIGIN)
        self.assertEqual(r.status_code, 401)
        self.c.post(f"/admin/accounts/{aid}/enable", data={"csrf": tok})
        self.assertEqual(self.c.post(f"/admin/accounts/{aid}/trial", data={"csrf": tok}).status_code, 400)   # reason required
        self.assertEqual(self.c.post(f"/admin/accounts/{aid}/trial", data={"csrf": tok, "reason": "extended pilot"}).status_code, 303)
        self.assertEqual(len(self.store.trials(aid)), 1)
        actions = [e["action"] for e in self.store.audit_log(100)]
        for a in ("account_disabled", "account_enabled", "trial_issued", "sign_in"):
            self.assertIn(a, actions)
        self.assertIn("extended pilot", self.c.get("/admin/audit").text)
        self.assertEqual(self.c.get("/admin/trials").status_code, 200)

    def test_reviews_are_written_by_customers_and_published_only_after_approval(self):
        customer = self.client()
        self.activate(customer)
        tok = self.csrf(customer, "/portal/review")
        good = {"csrf": tok, "name": "Ana Silva", "role": "DFIR analyst", "org": "Acme DFIR", "stars": "5",
                "text": "Every finding pointed back to the evidence it came from.", "consent": "1"}
        self.assertEqual(customer.post("/portal/review", data={**good, "csrf": "x"}).status_code, 403)
        self.assertEqual(customer.post("/portal/review", data={**good, "consent": ""}).status_code, 400)
        self.assertEqual(customer.post("/portal/review", data={**good, "stars": "6"}).status_code, 400)
        self.assertEqual(customer.post("/portal/review", data={**good, "text": "too short"}).status_code, 400)
        self.assertEqual(customer.post("/portal/review", data=good).status_code, 200)
        self.assertEqual(json.loads(self.c.get("/reviews.json").text), {"reviews": []})        # nothing public before approval
        self.assertEqual(customer.get("/admin/reviews").status_code, 403)
        _, secret = self.admin()
        self.admin_login(self.c, secret)
        atok = self.csrf(self.c, "/admin")
        page = self.c.get("/admin/reviews").text
        self.assertIn("Every finding pointed back", page)
        rid = re.search(r'/admin/reviews/(rv_[0-9a-f]+)/approve', page).group(1)
        self.assertEqual(self.c.post(f"/admin/reviews/{rid}/approve", data={"csrf": "x"}).status_code, 403)
        self.assertEqual(self.c.post(f"/admin/reviews/{rid}/approve", data={"csrf": atok}).status_code, 303)
        pub = json.loads(self.client().get("/reviews.json").text)["reviews"]
        self.assertEqual(pub, [{"name": "Ana Silva", "role": "DFIR analyst", "org": "Acme DFIR", "stars": 5,
                                "text": "Every finding pointed back to the evidence it came from.", "approved": True}])
        self.assertNotIn("ana@example.com", json.dumps(pub))
        customer.post("/portal/review", data={**good, "text": "Edited: the signed export made handing the case over simple."})
        self.assertEqual(json.loads(self.c.get("/reviews.json").text), {"reviews": []})        # an edit goes back for approval
        actions = [e["action"] for e in self.store.audit_log(100)]
        self.assertIn("review_submitted", actions)
        self.assertIn("review_approved", actions)

    def test_audit_log_is_append_only(self):
        self.store.audit("x", "y")
        with self.assertRaises(sqlite3.DatabaseError):
            self.store._db.execute("UPDATE audit SET action='z'")
        with self.assertRaises(sqlite3.DatabaseError):
            self.store._db.execute("DELETE FROM audit")


class Config(unittest.TestCase):
    def setUp(self):
        from cryptography.hazmat.primitives import serialization as ser
        self.d = tempfile.TemporaryDirectory()
        self.addCleanup(self.d.cleanup)
        d = self.d.name
        key = Ed25519PrivateKey.generate()

        def write(name, data, mode=0o600):
            path = os.path.join(d, name)
            with open(path, "wb") as f:
                f.write(data)
            os.chmod(path, mode)
            return path
        self.env = {
            "ARGUS_PORTAL_DB": os.path.join(d, "p.db"), "ARGUS_PORTAL_BASE_URL": "https://portal.example.com",
            "ARGUS_PORTAL_TRIAL_KEY_FILE": write("k.pem", key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8,
                                                                           ser.BestAvailableEncryption(b"pass-phrase-1"))),
            "ARGUS_PORTAL_TRIAL_KEY_PASSPHRASE_FILE": write("pass", b"pass-phrase-1\n"), "ARGUS_PORTAL_TRIAL_KEY_ID": "trial-2027",
            "ARGUS_PORTAL_MFA_KEY_FILE": write("mfa", os.urandom(32).hex().encode()), "ARGUS_PORTAL_MAIL": "outbox:" + os.path.join(d, "out"),
            "ARGUS_PORTAL_MAIL_FROM": "no-reply@example.com"}
        self.plain = write("plain.pem", key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()))
        self.write = write

    def build(self, **over):
        from argus_portal.config import build
        env = dict(self.env, **over)
        return build({k: v for k, v in env.items() if v is not None})

    def test_good_config_builds_with_secure_cookies(self):
        p = self.build()
        self.addCleanup(p.store.close)
        self.assertTrue(p.secure_cookies)
        self.assertEqual(p.cookie, "__Host-ravnir_portal")
        self.assertEqual(oct(os.stat(self.env["ARGUS_PORTAL_DB"]).st_mode & 0o777), "0o600")

    def test_unsafe_configs_are_refused(self):
        from argus_portal.config import PortalConfigError
        loose = self.write("loose", b"pass-phrase-1", 0o644)
        for over in ({"ARGUS_PORTAL_BASE_URL": "http://portal.example.com"},
                     {"ARGUS_PORTAL_BASE_URL": "http://portal.example.com", "ARGUS_PORTAL_INSECURE_COOKIES": "1"},
                     {"ARGUS_PORTAL_TRIAL_KEY_ID": "vendor-2027"},
                     {"ARGUS_PORTAL_TRIAL_KEY_FILE": self.plain},
                     {"ARGUS_PORTAL_TRIAL_KEY_PASSPHRASE_FILE": loose},
                     {"ARGUS_PORTAL_MAIL": "sendmail"},
                     {"ARGUS_PORTAL_MAIL_FROM": None}):
            with self.assertRaises(PortalConfigError, msg=str(over)):
                self.build(**over)
        p = self.build(ARGUS_PORTAL_BASE_URL="http://localhost:8095", ARGUS_PORTAL_INSECURE_COOKIES="1")
        self.addCleanup(p.store.close)
        self.assertFalse(p.secure_cookies)

    def test_release_manifest_needs_https_and_sha256(self):
        from argus_portal.config import PortalConfigError, load_manifest
        ok = self.write("m.json", json.dumps({"files": [{"name": "r.tgz", "platform": "Linux", "url": "https://x.example/r.tgz",
                                                         "sha256": "a" * 64}]}).encode())
        self.assertEqual(load_manifest(ok)[0]["platform"], "Linux")
        for bad in ({"name": "r.tgz", "url": "http://x.example/r.tgz", "sha256": "a" * 64},
                    {"name": "../r.tgz", "url": "https://x.example/r.tgz", "sha256": "a" * 64},
                    {"name": "r.tgz", "url": "https://x.example/r.tgz", "sha256": "nope"}):
            with self.assertRaises(PortalConfigError, msg=str(bad)):
                load_manifest(self.write("b.json", json.dumps({"files": [bad]}).encode()))


if __name__ == "__main__":
    unittest.main()


class PaidLicences(Base):
    """Billing issues the licence (vendor key); the portal only verifies, matches the account, stores and emails it."""

    def setUp(self):
        super().setUp()
        self.vendor = Ed25519PrivateKey.generate()
        self.keys = {"owner-2027": self.vendor.public_key()}
        self.activate()
        self.aid = self.store.account_by_email("ana@example.com")["id"]

    def row(self, lid="P-sub_1-20270210-abcd1234", account=None, key=None, key_id="owner-2027", plan="professional", body=None):
        payload = {"license_id": lid, "customer": "Acme DFIR", "plan": plan, "deployment": "self_hosted", "seats": 5,
                   "issued_at": "2027-01-10T09:00:00+00:00", "not_before": "2027-01-10T09:00:00+00:00",
                   "not_after": "2027-02-17T09:00:00+00:00"}
        doc = licensing.sign(payload, key or self.vendor, key_id)
        if body is None:
            body = json.dumps({"data": {"custom_data": {"portal_account": account or self.aid}}})
        return {"license_id": lid, "subscription_id": "sub_1", "plan": plan, "not_after": payload["not_after"], "issued_at": payload["issued_at"],
                "document": json.dumps(doc), "body": body}

    def test_portal_shows_the_current_plan_and_the_downloads_page_lists_files(self):
        from argus_portal.paid import import_paid
        import_paid(self.store, [self.row()], self.keys, lambda *_: True)
        page = self.c.get("/portal").text
        self.assertIn("Your subscription", page)
        self.assertIn("Your current plan", page)
        self.assertIn("support@ravnir.org", page)
        for needle in ("Profile details", "Username", "Get started", "dtile", "/static/3d/server.jpg", "Plans and subscription", 'class="usermenu"', "My dashboard", "Free trial and downloads", "Log out"):
            self.assertIn(needle, page, needle)
        self.assertNotIn("<script", page)
        d = self.c.get("/portal/downloads")
        self.assertEqual(d.status_code, 200)
        for needle in ("Choose your download", "Linux x64", "ravnir-linux-x64.tar.gz", "0" * 64, "Download now", "sha256sum ravnir-linux-x64.tar.gz",
                       "/portal/download/ravnir-linux-x64.tar.gz"):
            self.assertIn(needle, d.text, needle)
        self.assertNotIn("You do not have a licence yet", d.text)
        self.assertEqual(self.client().get("/portal/downloads").headers["location"], "/login")
        self.p.files = []
        self.assertIn("first public build is being prepared", self.c.get("/portal/downloads").text)

    def test_import_matches_stores_once_and_serves_only_to_the_owner(self):
        from argus_portal.paid import import_paid
        sent = []
        rep = import_paid(self.store, [self.row()], self.keys, lambda acc, lic: sent.append((acc["email"], lic["plan"])) or True)
        self.assertEqual((rep.imported, rep.unmatched, rep.rejected), (["P-sub_1-20270210-abcd1234"], [], []))
        self.assertEqual(sent, [("ana@example.com", "professional")])
        self.assertIsNotNone(self.store.paid()[0]["emailed_at"])
        again = import_paid(self.store, [self.row()], self.keys, lambda *_: sent.append("twice") or True)
        self.assertEqual((again.imported, again.already, len(sent)), ([], 1, 1))     # idempotent: no second copy, no second email
        page = self.c.get("/portal").text
        self.assertIn("Professional", page)
        self.assertIn("/portal/licence/P-sub_1-20270210-abcd1234", page)
        doc = self.c.get("/portal/licence/P-sub_1-20270210-abcd1234")
        self.assertEqual(doc.status_code, 200)
        self.assertEqual(licensing.verify(json.loads(doc.text), self.keys).plan, "professional")
        other = self.client()
        self.activate(other, "bob@example.com")
        self.assertEqual(other.get("/portal/licence/P-sub_1-20270210-abcd1234").status_code, 404)

    def test_unknown_or_missing_account_is_not_stored(self):
        from argus_portal.paid import import_paid
        rep = import_paid(self.store, [self.row(account="acc_nobody"), self.row(lid="P-sub_2-x", body="{}")], self.keys)
        self.assertEqual((rep.imported, len(rep.unmatched)), ([], 2))
        self.assertEqual(self.store.paid(), [])

    def test_forged_or_foreign_signature_and_trial_key_are_refused(self):
        from argus_portal.paid import import_paid
        stranger = Ed25519PrivateKey.generate()
        rep = import_paid(self.store, [self.row(lid="P-forged-1", key=stranger)], self.keys)
        self.assertEqual((rep.imported, len(rep.rejected)), ([], 1))
        # The portal's own trial key cannot be made to deliver a paid plan, even if its public key were in the list.
        keys = {**self.keys, "trial-test": self.key.public_key()}
        rep = import_paid(self.store, [self.row(lid="P-trialkey-1", key=self.key, key_id="trial-test")], keys)
        self.assertEqual((rep.imported, len(rep.rejected)), ([], 1))
        # A row whose id does not match the signed document is refused.
        bad = self.row(); bad["license_id"] = "P-other-1"
        self.assertEqual(len(import_paid(self.store, [bad], self.keys).rejected), 1)
        self.assertEqual(self.store.paid(), [])

    def test_reads_the_real_billing_ledger_read_only(self):
        sys.path[:0] = [str(ROOT / "services" / "billing")]
        from argus_billing.store import Ledger
        from argus_portal.paid import import_paid, read_ledger
        path = os.path.join(self.tmp.name, "ledger.db")
        led = Ledger(path)
        r = self.row()
        led.record(provider="paddle", event_id="evt_1", event_type="subscription.activated", occurred_at="2027-01-10T09:00:00Z",
                   received_at="2027-01-10T09:00:00+00:00", body_sha256="0" * 64, body=r["body"].encode(), subscription_id="sub_1",
                   outcome="issued", detail="x", licence={"license_id": r["license_id"], "customer": "Acme", "plan": "professional",
                                                         "not_after": r["not_after"], "document": r["document"]})
        led.close()
        rows = read_ledger(path)
        self.assertEqual(len(rows), 1)
        self.assertEqual(import_paid(self.store, rows, self.keys).imported, [r["license_id"]])
        with self.assertRaises(sqlite3.OperationalError):
            db = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
            db.execute("DELETE FROM licences")


class Checkout(Base):
    PRICE = lambda n: "pri_" + n * 26
    CFG = {"environment": "sandbox", "client_token": "test_" + "a1b2c3d4e5" * 3,
           "prices": {p: {"monthly": "pri_" + (p[0] * 26), "annual": "pri_" + (p[0].upper().lower() + "9" * 25)} for p in ("individual", "professional", "team")},
           "discounts": {"monthly": "dsc_" + "m" * 26, "annual": "dsc_" + "y" * 26}, "offer_ends": "2027-02-01"}

    def setUp(self):
        super().setUp()
        from argus_portal import checkout as CK
        self.CK = CK
        self.p.checkout = CK.parse(self.CFG)
        self.activate()

    def test_buy_page_carries_account_price_and_discount_and_relaxes_csp_only_there(self):
        r = self.c.get("/portal/buy?plan=professional&cycle=annual")
        self.assertEqual(r.status_code, 200)
        aid = self.store.account_by_email("ana@example.com")["id"]
        for needle in (f'data-account="{aid}"', 'data-price="pri_p' + "9" * 25 + '"', 'data-discount="dsc_' + "y" * 26 + '"',
                       'data-env="sandbox"', "cdn.paddle.com/paddle/v2/paddle.js", "/static/checkout.js"):
            self.assertIn(needle, r.text)
        self.assertIn("https://cdn.paddle.com", r.headers["content-security-policy"])
        self.assertNotIn("X-Ravnir-Csp", r.headers)
        self.assertNotIn("script-src 'self' https://cdn", self.c.get("/portal").headers["content-security-policy"])
        self.assertNotIn("paddle", self.c.get("/portal").headers["content-security-policy"])
        self.assertNotIn('id="qty"', r.text)
        self.assertIn('id="qty"', self.c.get("/portal/buy?plan=team&cycle=monthly").text)       # examiners only for Team

    def test_plan_cards_show_real_prices_the_offer_and_subscribe_links(self):
        page = self.c.get("/portal").text
        for needle in ("Free trial", "Individual", "Professional", "Team", "Enterprise", "$50", "$100", "$90", "$60", "$120", "$110",
                       "per examiner per month", "/portal/buy?plan=team&amp;cycle=annual", "/portal/buy?plan=individual&amp;cycle=monthly",
                       "Launch offer", "40% off your first year", "1 February 2027", "Start my 14-day trial",
                       "<s>$50</s> <b>$30</b>", "<s>$100</s> <b>$60</b>", "<s>$90</s> <b>$54</b>", "Contact sales"):
            self.assertIn(needle, page, needle)
        self.wall[0] = datetime(2027, 2, 2, tzinfo=timezone.utc).timestamp()      # after the offer: it is not advertised
        after = self.c.get("/portal").text
        self.assertNotIn("Launch offer", after)
        self.assertNotIn("<s>$50</s>", after)                                   # list prices only once the offer is over

    def test_offer_over_means_no_discount_is_sent(self):
        self.wall[0] = datetime(2027, 2, 2, 12, tzinfo=timezone.utc).timestamp()
        r = self.c.get("/portal/buy?plan=individual&cycle=monthly")
        self.assertIn('data-discount=""', r.text)

    def test_unknown_plan_signed_out_and_unconfigured(self):
        self.assertEqual(self.c.get("/portal/buy?plan=gold&cycle=annual").status_code, 400)
        self.assertEqual(self.c.get("/portal/buy?plan=team&cycle=weekly").status_code, 400)
        anon = self.client().get("/portal/buy?plan=team&cycle=annual")
        self.assertEqual(anon.status_code, 303)
        self.assertEqual(anon.headers["location"], "/login?next=%2Fportal%2Fbuy%3Fplan%3Dteam%26cycle%3Dannual")
        self.p.checkout = None
        self.assertEqual(self.c.get("/portal/buy?plan=team&cycle=annual").status_code, 503)

    def test_login_returns_to_the_buy_page_but_never_to_another_address(self):
        c = self.client()
        page = c.get("/login?next=%2Fportal%2Fbuy%3Fplan%3Dteam%26cycle%3Dannual")
        self.assertIn('name="next" value="/portal/buy?plan=team&amp;cycle=annual"', page.text)
        r = c.post("/login", data={"email": "ana@example.com", "password": PW, "next": "/portal/buy?plan=team&cycle=annual"}, headers=ORIGIN)
        self.assertEqual(r.headers["location"], "/portal/buy?plan=team&cycle=annual")
        for evil in ("https://evil.example/", "//evil.example", "/admin", "/portal/buy?plan=team&cycle=annual&x=1"):
            r = self.client().post("/login", data={"email": "ana@example.com", "password": PW, "next": evil}, headers=ORIGIN)
            self.assertEqual(r.headers["location"], "/portal")

    def test_settings_refuse_mismatched_or_secret_looking_values(self):
        bad = [{**self.CFG, "environment": "production"},                                   # test_ token with production
               {**self.CFG, "client_token": "pdl_live_apikey" + "x" * 30},                  # an API key is never accepted
               {**self.CFG, "prices": {"individual": {"monthly": "pri_" + "a" * 26}}},
               {**self.CFG, "discounts": {"monthly": "nope"}}, {**self.CFG, "offer_ends": "soon"}, {**self.CFG, "extra": 1}]
        for cfg in bad:
            with self.assertRaises(self.CK.CheckoutConfigError, msg=str(cfg)[:60]):
                self.CK.parse(cfg)
