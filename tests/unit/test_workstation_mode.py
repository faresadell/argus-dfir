"""ARGUS_ENV=workstation: every production security rule except SQLite; accounts, a licence and a loopback-only API are required."""
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "packages" / "core"), str(ROOT / "services" / "api"), str(ROOT / "services" / "worker")]
from argus_core.config import Config, strict  # noqa: E402
from argus_core.errors import ConfigError  # noqa: E402


def env(**kw):
    e = {"ARGUS_ENV": "workstation", "ARGUS_DATA_DIR": "/tmp/argus-ws-test", "ARGUS_AUTH": "session"}
    e.update(kw)
    return {k: v for k, v in e.items() if v is not None}


class WorkstationMode(unittest.TestCase):
    def test_sqlite_allowed_and_licence_required(self):
        cfg = Config.from_env(env())
        self.assertEqual((cfg.env, cfg.backend), ("workstation", "sqlite"))
        self.assertTrue(strict("workstation") and strict("production") and not strict("development"))
        from argus_core.cli import _auth_factory
        from argus_core.service import EvidenceService
        with tempfile.TemporaryDirectory() as d:
            c = Config.from_env(env(ARGUS_DATA_DIR=d))
            svc = EvidenceService.from_config(c, _auth_factory(c.auth, c.env))
            self.assertTrue(svc.license_required)
            self.assertFalse(svc.license_state()["writable"])          # no licence -> read-only, never "development"

    def test_production_rules_apply(self):
        for bad in (env(ARGUS_AUTH="none"), env(ARGUS_AUTH=None), env(ARGUS_DEV_AUTH="1", ARGUS_AUTH=None),
                    env(ARGUS_ARGON2_MEMORY_KIB="1024"), env(ARGUS_ARGON2_ITERATIONS="1"),
                    env(ARGUS_DB_BACKEND="postgres", ARGUS_DATABASE_URL="postgresql://u@db.example/argus")):
            with self.assertRaises(ConfigError, msg=bad):
                Config.from_env(bad)

    def test_api_is_loopback_only(self):
        from argus_api.settings import ApiSettings
        ApiSettings.from_env({"ARGUS_API_HOST": "127.0.0.1"}, env="workstation")
        for bad in ({"ARGUS_API_HOST": "0.0.0.0", "ARGUS_API_TLS_TERMINATED_UPSTREAM": "1", "ARGUS_TRUSTED_PROXIES": "10.0.0.1"},
                    {"ARGUS_API_HOST": "127.0.0.1", "ARGUS_TRUSTED_PROXIES": "10.0.0.1"},
                    {"ARGUS_API_HOST": "127.0.0.1", "ARGUS_CORS_ORIGINS": "https://example.com"}):
            with self.assertRaises(ConfigError, msg=bad):
                ApiSettings.from_env(bad, env="workstation")

    def test_unsafe_worker_and_oidc_http_refused(self):
        from argus_worker.settings import WorkerSettings
        with self.assertRaises(ConfigError):
            WorkerSettings.from_env(Path("/tmp/x"), "workstation", {"ARGUS_WORKER_BACKEND": "unsafe-local", "ARGUS_WORKER_ALLOW_UNSAFE": "1"})
        from argus_core.oidc import OidcSettings
        with self.assertRaises(ConfigError):
            OidcSettings.from_env({"ARGUS_OIDC_ISSUER": "http://127.0.0.1:9", "ARGUS_OIDC_CLIENT_ID": "c",
                                   "ARGUS_OIDC_REDIRECT_URI": "http://127.0.0.1/cb", "ARGUS_OIDC_ALLOW_HTTP_LOOPBACK": "1"},
                                  "workstation", lambda p, w: "")


if __name__ == "__main__":
    unittest.main()
