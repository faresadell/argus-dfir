"""A minimal OpenID Connect provider on a loopback port, for tests only. It publishes discovery, JWKS and a token endpoint, and mints ID
tokens with an ephemeral RSA key (or a deliberately broken variant chosen by the test). It is NOT a real identity provider: a real-IdP test
needs a customer or development tenant and is listed as open in docs/LAUNCH_PROGRAM.md."""
from __future__ import annotations

import base64
import hashlib
import json
import secrets
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from cryptography.hazmat.primitives import hashes, serialization  # noqa: F401
from cryptography.hazmat.primitives.asymmetric import padding, rsa


def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


class FakeIdP:
    CLIENT_ID = "argus-test"
    CLIENT_SECRET = "test-only-client-secret"

    def __init__(self) -> None:
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.kid = "k1"
        self.codes: dict = {}           # code -> {nonce, challenge, sub, claims_override, header_override}
        self.token_requests: list = []
        idp = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):  # quiet
                pass

            def _json(self, code, obj):
                body = json.dumps(obj).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                if self.path == "/.well-known/openid-configuration":
                    return self._json(200, {"issuer": idp.issuer, "authorization_endpoint": idp.issuer + "/authorize",
                                            "token_endpoint": idp.issuer + "/token", "jwks_uri": idp.issuer + "/jwks",
                                            "code_challenge_methods_supported": ["S256"]})
                if self.path == "/jwks":
                    n = idp.key.public_key().public_numbers()
                    return self._json(200, {"keys": [{"kty": "RSA", "kid": idp.kid, "use": "sig", "alg": "RS256",
                                                      "n": b64u(n.n.to_bytes(256, "big")), "e": b64u(n.e.to_bytes(3, "big"))}]})
                self._json(404, {"error": "not_found"})

            def do_POST(self):
                if self.path != "/token":
                    return self._json(404, {"error": "not_found"})
                form = dict(urllib.parse.parse_qsl(self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode()))
                idp.token_requests.append({"form": form, "auth": self.headers.get("Authorization", "")})
                expect = "Basic " + base64.b64encode(f"{idp.CLIENT_ID}:{idp.CLIENT_SECRET}".encode()).decode()
                if self.headers.get("Authorization") != expect:
                    return self._json(401, {"error": "invalid_client"})
                c = idp.codes.pop(form.get("code", ""), None)
                if c is None:
                    return self._json(400, {"error": "invalid_grant"})
                if b64u(hashlib.sha256(form.get("code_verifier", "").encode()).digest()) != c["challenge"]:
                    return self._json(400, {"error": "invalid_grant"})
                self._json(200, {"access_token": "opaque", "token_type": "Bearer", "id_token": idp.id_token(c)})

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.issuer = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def stop(self) -> None:
        self.httpd.shutdown()

    def authorize(self, authorization_url: str, sub: str, **override) -> tuple:
        """What the browser + provider do: returns (code, state) for the redirect back to ARGUS."""
        q = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(authorization_url).query))
        assert q["client_id"] == self.CLIENT_ID and q["code_challenge_method"] == "S256" and q["response_type"] == "code"
        code = secrets.token_urlsafe(16)
        self.codes[code] = {"nonce": q["nonce"], "challenge": q["code_challenge"], "sub": sub, **override}
        return code, q["state"]

    def id_token(self, c: dict) -> str:
        now = int(time.time())
        claims = {"iss": self.issuer, "aud": self.CLIENT_ID, "sub": c["sub"], "nonce": c["nonce"], "iat": now, "exp": now + 300,
                  "email": c["sub"] + "@example.test", "amr": ["pwd"]}
        claims.update(c.get("claims", {}))
        header = {"alg": "RS256", "kid": self.kid, "typ": "JWT"}
        header.update(c.get("header", {}))
        si = b64u(json.dumps(header).encode()) + "." + b64u(json.dumps(claims).encode())
        if header["alg"] == "none":
            return si + "."
        key = c.get("sign_with") or self.key
        return si + "." + b64u(key.sign(si.encode(), padding.PKCS1v15(), hashes.SHA256()))
