"""Transport-level controls, verified over real HTTP/HTTPS: rate limits (login per IP and per user, sensitive
operations, global), client-address trust (X-Forwarded-For only from configured proxies), TLS, CORS, and refusal of
insecure configurations (settings and the real `python -m argus_api` entry point)."""
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from support_api import ApiTestCase, PW, ROOT, require_stack, upw  # noqa: E402,F401
from support import force_remove  # noqa: E402


def login(cls, user, pw="wrong password here", xff=None):
    h = {"X-Forwarded-For": xff} if xff else {}
    return cls.http.post(cls.base + "/v1/auth/login", json={"username": user, "password": pw}, headers=h)


class LoginIpRateLimit(ApiTestCase):
    settings_kw = {"rate_login_ip_per_min": 8}

    def test_login_is_limited_per_client_ip_and_even_a_valid_login_is_blocked(self):
        statuses = [login(self, f"nobody.{i}").status_code for i in range(12)]
        self.assertIn(429, statuses)
        self.assertEqual(statuses[statuses.index(429):], [429] * (len(statuses) - statuses.index(429)))
        r = login(self, "alice", upw("alice"))
        self.assertEqual(r.status_code, 429)
        self.assertEqual(r.json()["error"]["code"], "rate_limited")
        self.assertRegex(r.headers["Retry-After"], r"^\d+$")
        self.assertNotIn("token", r.text)

    def test_spoofed_forwarded_for_does_not_bypass_when_no_proxy_is_trusted(self):
        got = [login(self, f"spoof.{i}", xff=f"203.0.113.{i}").status_code for i in range(14)]
        self.assertIn(429, got)


class LoginUserRateLimit(ApiTestCase):
    settings_kw = {"rate_login_user_per_min": 3}

    def test_per_username_limit_protects_one_account_without_affecting_others(self):
        victim = [login(self, "victim.user").status_code for _ in range(5)]
        self.assertEqual(victim[:3], [401, 401, 401])
        self.assertEqual(victim[3:], [429, 429])
        self.assertEqual(login(self, "VICTIM.USER").status_code, 429)  # case variants share the bucket
        self.assertEqual(login(self, "bob", upw("bob")).status_code, 200)


class SensitiveRateLimit(ApiTestCase):
    settings_kw = {"rate_sensitive_per_min": 4}

    def test_sensitive_operations_are_limited_per_authenticated_subject(self):
        codes = [self.call("POST", "/v1/evidence/x1/verify", "alice").status_code for _ in range(7)]
        self.assertEqual(codes[:4], [403] * 4)  # denied (not a member / unknown): the gate answers first
        self.assertEqual(codes[4:], [429] * 3)
        r = self.call("POST", "/v1/evidence/x1/verify", "alice")
        self.assertIn("Retry-After", r.headers)
        self.assertEqual(self.call("POST", "/v1/evidence/x1/verify", "bob").status_code, 403)  # separate budget
        self.assertEqual(self.call("GET", "/v1/auth/session", "alice").status_code, 200)  # non-sensitive still works


class GlobalRateLimit(ApiTestCase):
    settings_kw = {"rate_global_ip_per_min": 20}

    def test_global_per_ip_limit_applies_before_routing(self):
        codes = [self.http.get(self.base + "/healthz").status_code for _ in range(30)]
        self.assertIn(429, codes)
        self.assertLessEqual(codes.count(200), 20)


class TrustedProxyClientAddress(ApiTestCase):
    settings_kw = {"rate_login_ip_per_min": 3, "trusted_proxies": ("127.0.0.1/32",)}

    def test_forwarded_for_is_honoured_only_from_a_trusted_proxy(self):
        a = [login(self, f"pa.{i}", xff="198.51.100.7").status_code for i in range(5)]
        self.assertIn(429, a)  # one real client behind the proxy shares one bucket
        self.assertEqual(login(self, "pb.1", xff="198.51.100.8").status_code, 401)  # another client is unaffected
        # a client cannot prepend forged hops: the right-most untrusted hop (what the proxy saw) wins
        forged = [login(self, f"pc.{i}", xff=f"10.9.9.{i}, 198.51.100.7").status_code for i in range(3)]
        self.assertEqual(forged, [429, 429, 429])


class RateLimiterAndAddressUnit(unittest.TestCase):
    def setUp(self):
        require_stack()

    def test_sliding_window_expiry_and_bounded_memory(self):
        from argus_api.ratelimit import RateLimiter
        t = [0.0]
        rl = RateLimiter(lambda: t[0], max_keys=50)
        self.assertEqual([rl.check("b", "k", 3) for _ in range(3)], [None, None, None])
        wait = rl.check("b", "k", 3)
        self.assertIsInstance(wait, int)
        self.assertGreaterEqual(wait, 1)
        t[0] = 61.0
        self.assertIsNone(rl.check("b", "k", 3))
        for i in range(500):
            rl.check("b", f"k{i}", 3)
        self.assertLessEqual(len(rl._hits), 50)

    def test_client_ip_resolution(self):
        import ipaddress
        from argus_api.ratelimit import client_ip
        trusted = [ipaddress.ip_network("10.0.0.0/8")]
        self.assertEqual(client_ip("203.0.113.5", "1.2.3.4", []), "203.0.113.5")
        self.assertEqual(client_ip("203.0.113.5", "1.2.3.4", trusted), "203.0.113.5")  # untrusted peer: header ignored
        self.assertEqual(client_ip("10.0.0.2", "1.2.3.4, 10.0.0.9", trusted), "1.2.3.4")
        self.assertEqual(client_ip("10.0.0.2", "6.6.6.6, 1.2.3.4", trusted), "1.2.3.4")
        self.assertEqual(client_ip("10.0.0.2", "garbage", trusted), "10.0.0.2")
        self.assertEqual(client_ip(None, None, trusted), "unknown")


class SettingsAreFailClosed(unittest.TestCase):
    def setUp(self):
        require_stack()
        self.tmp = Path(tempfile.mkdtemp(prefix="argus-cfg-"))
        self.addCleanup(force_remove, self.tmp)

    def env(self, **kw):
        from argus_api.settings import ApiSettings
        return ApiSettings.from_env({k: v for k, v in kw.items()}, kw.get("ARGUS_ENV", "development"))

    def refused(self, frag, **kw):
        from argus_core.errors import ConfigError
        with self.assertRaises(ConfigError) as cm:
            self.env(**kw)
        self.assertIn(frag, str(cm.exception))

    def key_and_cert(self, mode=0o600):
        k, c = self.tmp / "k.pem", self.tmp / "c.pem"
        k.write_text("k")
        c.write_text("c")
        os.chmod(k, mode)
        return str(k), str(c)

    def test_defaults_are_loopback_http_only(self):
        s = self.env()
        self.assertEqual((s.host, s.secure_transport, s.cors_origins), ("127.0.0.1", False, ()))

    def test_plain_http_on_a_routable_address_is_refused(self):
        self.refused("loopback", ARGUS_API_HOST="0.0.0.0")
        self.refused("loopback", ARGUS_API_HOST="192.0.2.10")

    def test_production_requires_tls_hosts_and_https_origins(self):
        self.refused("requires TLS", ARGUS_ENV="production", ARGUS_ALLOWED_HOSTS="argus.example")
        k, c = self.key_and_cert()
        self.refused("ARGUS_ALLOWED_HOSTS", ARGUS_ENV="production", ARGUS_API_TLS_CERT_FILE=c, ARGUS_API_TLS_KEY_FILE=k)
        self.refused("https", ARGUS_ENV="production", ARGUS_API_TLS_CERT_FILE=c, ARGUS_API_TLS_KEY_FILE=k,
                     ARGUS_ALLOWED_HOSTS="argus.example", ARGUS_CORS_ORIGINS="http://ui.example")
        ok = self.env(ARGUS_ENV="production", ARGUS_API_TLS_CERT_FILE=c, ARGUS_API_TLS_KEY_FILE=k,
                      ARGUS_ALLOWED_HOSTS="argus.example", ARGUS_API_HOST="0.0.0.0")
        self.assertTrue(ok.tls_direct)

    def test_upstream_tls_needs_a_declared_proxy_boundary(self):
        self.refused("ARGUS_TRUSTED_PROXIES", ARGUS_API_TLS_TERMINATED_UPSTREAM="1")
        s = self.env(ARGUS_ENV="production", ARGUS_API_TLS_TERMINATED_UPSTREAM="1", ARGUS_TRUSTED_PROXIES="10.0.0.0/8",
                     ARGUS_ALLOWED_HOSTS="argus.example", ARGUS_API_HOST="10.1.1.1")
        self.assertTrue(s.secure_transport)
        self.refused("IP/CIDR", ARGUS_TRUSTED_PROXIES="not-an-ip")

    def test_tls_key_hygiene(self):
        k, c = self.key_and_cert(0o644)
        self.refused("no group/other", ARGUS_API_TLS_CERT_FILE=c, ARGUS_API_TLS_KEY_FILE=k)
        self.refused("together", ARGUS_API_TLS_CERT_FILE=c)

    def test_wildcards_and_bad_numbers_are_refused(self):
        self.refused("wildcards", ARGUS_ALLOWED_HOSTS="*")
        self.refused("wildcards", ARGUS_CORS_ORIGINS="*")
        self.refused("without a path", ARGUS_CORS_ORIGINS="https://ui.example/")
        self.refused("integer", ARGUS_RATE_LOGIN_IP_PER_MIN="many")
        self.refused("between", ARGUS_API_MAX_JSON_BYTES="1")

    def test_entry_point_refuses_to_start_insecurely(self):
        base = {k: v for k, v in os.environ.items() if not k.startswith("ARGUS_")}
        base.update({"PYTHONPATH": os.pathsep.join(str(ROOT / p) for p in ("packages/core", "services/api")),
                     "ARGUS_DATA_DIR": str(self.tmp / "data"), "ARGUS_AUTH": "session"})
        for extra, frag in (({"ARGUS_API_HOST": "0.0.0.0"}, "loopback"),
                            ({"ARGUS_AUTH": "none"}, "ARGUS_AUTH=session"),
                            ({"ARGUS_ENV": "production", "ARGUS_DB_BACKEND": "sqlite"}, "development-only")):
            p = subprocess.run([sys.executable, "-P", "-m", "argus_api"], env={**base, **extra}, capture_output=True,
                               text=True, timeout=60, cwd=str(self.tmp))
            self.assertEqual(p.returncode, 2, (extra, p.stderr))
            self.assertIn("refusing to start", p.stderr)
            self.assertIn(frag, p.stderr)
        self.assertFalse((self.tmp / "data").exists(), "nothing may be created before the configuration is accepted")


class CorsTests(ApiTestCase):
    settings_kw = {"cors_origins": ("https://ui.example",)}

    def test_only_configured_origins_are_allowed_and_no_credentials_mode(self):
        r = self.http.get(self.base + "/healthz", headers={"Origin": "https://ui.example"})
        self.assertEqual(r.headers.get("Access-Control-Allow-Origin"), "https://ui.example")
        self.assertNotIn("Access-Control-Allow-Credentials", r.headers)
        r = self.http.get(self.base + "/healthz", headers={"Origin": "https://evil.example"})
        self.assertNotIn("Access-Control-Allow-Origin", r.headers)
        pre = self.http.options(self.base + "/v1/cases", headers={"Origin": "https://ui.example",
                                                                 "Access-Control-Request-Method": "POST"})
        self.assertEqual(pre.status_code, 204)
        self.assertIn("Authorization", pre.headers["Access-Control-Allow-Headers"])
        bad = self.http.options(self.base + "/v1/cases", headers={"Origin": "https://evil.example",
                                                                 "Access-Control-Request-Method": "POST"})
        self.assertNotIn("Access-Control-Allow-Origin", bad.headers)

    def test_no_cookies_are_ever_set_so_csrf_does_not_apply(self):
        r = self.http.post(self.base + "/v1/auth/login", json={"username": "alice", "password": upw("alice")})
        self.assertEqual(r.status_code, 200)
        self.assertNotIn("Set-Cookie", r.headers)
        # a request carrying a cookie but no bearer token is simply unauthenticated
        r = self.http.get(self.base + "/v1/cases", headers={"Cookie": f"session={self.tokens['alice']}"})
        self.assertEqual(r.status_code, 401)


def _make_cert(d: Path):
    if not shutil.which("openssl"):
        raise unittest.SkipTest("openssl NOT available: TLS test was NOT run")
    k, c = d / "key.pem", d / "cert.pem"
    r = subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(k), "-out", str(c),
                        "-days", "1", "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1,DNS:localhost"],
                       capture_output=True, text=True)
    if r.returncode != 0:
        raise unittest.SkipTest(f"could not create a test certificate: {r.stderr[:200]}")
    os.chmod(k, 0o600)
    return str(c), str(k)


class TlsServing(ApiTestCase):
    """The server really speaks HTTPS with a throw-away self-signed certificate created for this test only."""

    @classmethod
    def setUpClass(cls):
        require_stack()
        cls._certdir = Path(tempfile.mkdtemp(prefix="argus-tls-"))
        cls.certfile, cls.keyfile = _make_cert(cls._certdir)
        cls.settings_kw = {"tls_cert_file": cls.certfile, "tls_key_file": cls.keyfile}
        super().setUpClass()

    @classmethod
    def tearDownClass(cls):
        super().tearDownClass()
        force_remove(cls._certdir)

    def test_https_works_with_hsts_and_plain_http_does_not(self):
        r = self.http.get(self.base + "/healthz")
        self.assertEqual(r.status_code, 200)
        self.assertTrue(self.base.startswith("https://"))
        self.assertIn("max-age", r.headers.get("Strict-Transport-Security", ""))
        import requests
        with self.assertRaises(requests.exceptions.RequestException):
            s = requests.Session()
            s.trust_env = False
            s.get(self.base.replace("https://", "http://") + "/healthz", timeout=5)
        with self.assertRaises(requests.exceptions.SSLError):
            s = requests.Session()
            s.trust_env = False
            s.get(self.base + "/healthz", timeout=5)  # default CAs do not trust the throw-away certificate
        self.assertEqual(self.call("GET", "/v1/auth/session", "alice").status_code, 200)


class DocumentationMatchesTheCode(unittest.TestCase):
    def test_every_endpoint_is_documented_and_in_openapi(self):
        require_stack()
        from argus_api.endpoints import ENDPOINTS
        from argus_api.openapi import build_openapi
        from argus_api.settings import ApiSettings
        doc = (ROOT / "docs" / "spec" / "API.md").read_text()
        spec = build_openapi(ENDPOINTS, ApiSettings())
        for e in ENDPOINTS:
            self.assertIn(f"| {e.method} | `{e.path}` |", doc, f"{e.method} {e.path} missing from docs/spec/API.md")
            self.assertIn(e.method.lower(), spec["paths"][e.path], f"{e.method} {e.path} missing from OpenAPI")
        self.assertEqual(spec["openapi"][:1], "3")


if __name__ == "__main__":
    unittest.main()
