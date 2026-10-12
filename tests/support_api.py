"""Starts the REAL API under uvicorn on a loopback port (optionally TLS) for tests, against a fresh SQLite service
with real session authentication (cheap Argon2 parameters). Needs `requests` (system package); skipped loudly if missing."""
from __future__ import annotations

import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for p in (ROOT / "packages" / "core", ROOT / "services" / "api", ROOT / "tests"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

from support import force_remove  # noqa: E402

PW = "correct horse battery staple"


def upw(name: str) -> str:
    return f"{PW} {name[::-1]}"  # the policy forbids passwords that contain the username


def require_stack():
    try:
        import requests, starlette, uvicorn, pydantic  # noqa: F401,E401
    except ImportError as e:
        raise unittest.SkipTest(f"API dependencies NOT available ({e.name}): API tests were NOT run")


def make_service(tmp: Path):
    from argus_core.passwords import Argon2idHasher, Argon2Params
    from argus_core.service import EvidenceService
    from argus_core.session_auth import PasswordSessionAuthenticator
    hasher = Argon2idHasher(Argon2Params(64, 1, 1), production=False)
    return EvidenceService.open(tmp / "data", lambda repo: PasswordSessionAuthenticator(repo, hasher=hasher))


class Server:
    def __init__(self, svc, settings, certfile=None, keyfile=None):
        import uvicorn
        from argus_api.app import create_app
        self.app = create_app(svc, settings)
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        self.port = sock.getsockname()[1]
        sock.close()
        cfg = uvicorn.Config(self.app, host="127.0.0.1", port=self.port, log_config=None, access_log=False,
                             server_header=False, lifespan="off", ssl_certfile=certfile, ssl_keyfile=keyfile)
        self.server = uvicorn.Server(cfg)
        self.thread = threading.Thread(target=self.server.run, daemon=True)
        self.thread.start()
        for _ in range(100):
            if self.server.started:
                break
            time.sleep(0.05)
        else:
            raise RuntimeError("server did not start")
        self.scheme = "https" if certfile else "http"
        self.base = f"{self.scheme}://127.0.0.1:{self.port}"

    def stop(self):
        self.server.should_exit = True
        self.thread.join(5)
        self.app.api.jobs.shutdown()


class ApiTestCase(unittest.TestCase):
    """One server per class. Users: admin (root.admin), alice and bob (examiners)."""
    settings_kw: dict = {}

    @classmethod
    def setUpClass(cls):
        require_stack()
        import requests
        from argus_api.settings import ApiSettings
        cls.tmp = Path(tempfile.mkdtemp(prefix="argus-api-"))
        cls.svc = make_service(cls.tmp)
        auth = cls.svc.authenticator
        auth.bootstrap_admin("root.admin", PW)
        cls.settings = ApiSettings(rate_login_ip_per_min=1000, rate_login_user_per_min=1000,
                                   rate_sensitive_per_min=1000, rate_global_ip_per_min=100000,
                                   allowed_hosts=("127.0.0.1", "localhost"), **cls.settings_kw)
        cls.srv = Server(cls.svc, cls.settings)
        cls.http = requests.Session()
        cls.base = cls.srv.base
        cls.tokens = {}
        cls.tokens["root.admin"] = cls.login_token("root.admin", PW)
        for name in ("alice", "bob"):
            r = cls.call("POST", "/v1/users", "root.admin", json={"username": name, "password": upw(name),
                                                                     "role": "examiner"})
            assert r.status_code == 201, r.text
            cls.tokens[name] = cls.login_token(name, upw(name))

    @classmethod
    def tearDownClass(cls):
        cls.srv.stop()
        force_remove(cls.tmp)

    @classmethod
    def login_token(cls, user, pw):
        r = cls.http.post(cls.base + "/v1/auth/login", json={"username": user, "password": pw})
        assert r.status_code == 200, r.text
        return r.json()["token"]

    @classmethod
    def call(cls, method, path, who=None, *, token=None, **kw):
        headers = dict(kw.pop("headers", {}))
        tok = token if token is not None else (cls.tokens.get(who) if who else None)
        if tok:
            headers["Authorization"] = f"Bearer {tok}"
        return cls.http.request(method, cls.base + path, headers=headers, **kw)

    def error_code(self, r):
        return r.json()["error"]["code"]
