import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "packages", "core"))

from argus_core.config import Config, redact_url  # noqa: E402
from argus_core.errors import ConfigError  # noqa: E402

SECRET = "s3cr3t-pw"
PG = f"postgresql://argus_app:{SECRET}@db.example:5432/argus"


class ConfigTests(unittest.TestCase):
    def test_development_defaults_to_sqlite_but_requires_data_dir(self):
        c = Config.from_env({"ARGUS_DATA_DIR": "/tmp/x"})
        self.assertEqual((c.env, c.backend), ("development", "sqlite"))
        with self.assertRaises(ConfigError):
            Config.from_env({})

    def test_production_refuses_sqlite_and_implicit_backend(self):
        with self.assertRaises(ConfigError):
            Config.from_env({"ARGUS_ENV": "production", "ARGUS_DATA_DIR": "/d"})
        with self.assertRaises(ConfigError):
            Config.from_env({"ARGUS_ENV": "production", "ARGUS_DB_BACKEND": "sqlite", "ARGUS_DATA_DIR": "/d"})

    def test_invalid_values_rejected(self):
        base = {"ARGUS_DATA_DIR": "/d"}
        for bad in ({"ARGUS_ENV": "staging"}, {"ARGUS_DB_BACKEND": "mysql"}, {"ARGUS_MAX_UPLOAD_BYTES": "abc"},
                    {"ARGUS_MAX_UPLOAD_BYTES": "0"}, {"ARGUS_MAX_UPLOAD_BYTES": "-5"}):
            with self.assertRaises(ConfigError, msg=str(bad)):
                Config.from_env({**base, **bad})

    def test_postgres_requires_url_and_valid_scheme(self):
        base = {"ARGUS_DATA_DIR": "/d", "ARGUS_DB_BACKEND": "postgres"}
        for env in ({}, {"ARGUS_DATABASE_URL": "mysql://u@h/db"}, {"ARGUS_DATABASE_URL": "postgresql://u@h"}):
            with self.assertRaises(ConfigError, msg=str(env)):
                Config.from_env({**base, **env})
        self.assertEqual(Config.from_env({**base, "ARGUS_DATABASE_URL": PG}).backend, "postgres")

    def test_production_postgres_requires_tls_unless_unix_socket(self):
        base = {"ARGUS_ENV": "production", "ARGUS_DATA_DIR": "/d", "ARGUS_DB_BACKEND": "postgres"}
        for url in (PG, PG + "?sslmode=disable", PG + "?sslmode=prefer"):
            with self.assertRaises(ConfigError, msg=url):
                Config.from_env({**base, "ARGUS_DATABASE_URL": url})
        for url in (PG + "?sslmode=verify-full", PG + "?sslmode=require",
                    "postgresql:///argus?host=/var/run/postgresql&user=argus_app"):
            Config.from_env({**base, "ARGUS_DATABASE_URL": url})

    def test_url_file_support_and_exclusivity(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "url"
            f.write_text(PG + "\n")
            c = Config.from_env({"ARGUS_DATA_DIR": "/d", "ARGUS_DB_BACKEND": "postgres",
                                 "ARGUS_DATABASE_URL_FILE": str(f)})
            self.assertEqual(c.database_url, PG)
            with self.assertRaises(ConfigError):
                Config.from_env({"ARGUS_DATA_DIR": "/d", "ARGUS_DB_BACKEND": "postgres",
                                 "ARGUS_DATABASE_URL_FILE": str(f), "ARGUS_DATABASE_URL": PG})
            with self.assertRaises(ConfigError):
                Config.from_env({"ARGUS_DATA_DIR": "/d", "ARGUS_DB_BACKEND": "postgres",
                                 "ARGUS_DATABASE_URL_FILE": str(Path(d) / "missing")})

    def test_secrets_never_appear_in_repr_or_str(self):
        c = Config.from_env({"ARGUS_DATA_DIR": "/d", "ARGUS_DB_BACKEND": "postgres", "ARGUS_DATABASE_URL": PG})
        self.assertNotIn(SECRET, repr(c))
        self.assertNotIn(SECRET, str(c))
        self.assertIn("***", repr(c))
        self.assertNotIn(SECRET, redact_url(PG))
        self.assertEqual(redact_url("postgresql://u@h/db"), "postgresql://u@h/db")

    def test_no_hardcoded_credentials_in_source(self):
        root = Path(__file__).resolve().parents[2]
        for p in list((root / "packages").rglob("*.py")) + [root / ".env.example"]:
            text = p.read_text(encoding="utf-8")
            self.assertNotRegex(text, r"postgres(ql)?://[^\s:@/]+:[^\s@/]+@", msg=str(p))


class AuthConfigTests(unittest.TestCase):
    BASE = {"ARGUS_DATA_DIR": "/d"}
    PROD = {"ARGUS_ENV": "production", "ARGUS_DB_BACKEND": "postgres", "ARGUS_DATA_DIR": "/d",
            "ARGUS_DATABASE_URL": "postgresql://u@h.example/db?sslmode=verify-full"}

    def test_default_is_fail_closed(self):
        self.assertEqual(Config.from_env(self.BASE).auth.mode, "none")

    def test_session_mode_and_defaults(self):
        a = Config.from_env({**self.PROD, "ARGUS_AUTH": "session"}).auth
        self.assertEqual((a.mode, a.session_ttl_s, a.max_failures, a.lockout_s), ("session", 28800, 5, 900))

    def test_dev_auth_is_refused_in_production_and_exclusive_with_session(self):
        with self.assertRaises(ConfigError) as cm:
            Config.from_env({**self.PROD, "ARGUS_DEV_AUTH": "1"})
        self.assertIn("refused", str(cm.exception))
        with self.assertRaises(ConfigError):
            Config.from_env({**self.BASE, "ARGUS_DEV_AUTH": "1", "ARGUS_AUTH": "session"})
        self.assertEqual(Config.from_env({**self.BASE, "ARGUS_DEV_AUTH": "1"}).auth.mode, "dev")

    def test_invalid_values_rejected(self):
        for k, v in (("ARGUS_AUTH", "oauth"), ("ARGUS_SESSION_TTL_SECONDS", "5"), ("ARGUS_SESSION_TTL_SECONDS", "999999"),
                     ("ARGUS_SESSION_TTL_SECONDS", "abc"), ("ARGUS_LOGIN_MAX_FAILURES", "1"),
                     ("ARGUS_LOGIN_LOCKOUT_SECONDS", "1"), ("ARGUS_ARGON2_LANES", "0")):
            with self.assertRaises(ConfigError, msg=f"{k}={v}"):
                Config.from_env({**self.BASE, "ARGUS_AUTH": "session", k: v} if k != "ARGUS_AUTH" else {**self.BASE, k: v})

    def test_production_argon2_floor(self):
        weak = {**self.PROD, "ARGUS_AUTH": "session", "ARGUS_ARGON2_MEMORY_KIB": "1024"}
        with self.assertRaises(ConfigError):
            Config.from_env(weak)
        with self.assertRaises(ConfigError):
            Config.from_env({**self.PROD, "ARGUS_AUTH": "session", "ARGUS_ARGON2_ITERATIONS": "1"})
        Config.from_env({**self.BASE, "ARGUS_AUTH": "session", "ARGUS_ARGON2_MEMORY_KIB": "1024"})  # fine in development


if __name__ == "__main__":
    unittest.main()
