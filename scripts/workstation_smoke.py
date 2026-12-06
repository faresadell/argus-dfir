#!/usr/bin/env python3
"""Smoke test of a built ARGUS Workstation bundle, exactly as a customer would use it.

  python3 scripts/workstation_smoke.py dist/workstation/argus-workstation-<v>-linux-x86_64.tar.gz [--python 3.12]

In a fresh temporary directory it:
  1. checks the tarball's .sha256 and every file against SHA256SUMS;
  2. runs `init`, checks that the secret files are 0600 and that no password appears in the output;
  3. runs `start --no-browser` and checks that the API and console answer on 127.0.0.1 only;
  4. signs in as the examiner: with no licence the instance is read-only (creating a case is refused);
  5. installs an Individual licence (one seat) signed by an EPHEMERAL test key as the administrator; the runner's service account must
     not take that seat; the examiner can now create a case and upload evidence;
  6. runs `stop` and checks that no process it started is left.
Nothing here uses a real vendor key: the test key is trusted only through ARGUS_WORKSTATION_LICENSE_KEYS, which release builds refuse."""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import socket
import stat
import subprocess
import sys
import tarfile
import tempfile
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def listeners(ports) -> set:
    """(address, port) of LISTEN sockets on the given ports, from /proc/net/tcp{,6} (no external tool needed)."""
    import ipaddress
    out = set()
    for fam in ("tcp", "tcp6"):
        try:
            lines = Path(f"/proc/net/{fam}").read_text().splitlines()[1:]
        except OSError:
            continue
        for line in lines:
            f = line.split()
            if f[3] != "0A":
                continue
            hexip, hexport = f[1].split(":")
            port = int(hexport, 16)
            if port not in ports:
                continue
            raw = bytes.fromhex(hexip)
            raw = b"".join(raw[i:i + 4][::-1] for i in range(0, len(raw), 4))   # kernel stores each 32-bit word little-endian
            ip = ipaddress.ip_address(raw)
            if getattr(ip, "ipv4_mapped", None):
                ip = ip.ipv4_mapped
            out.add((str(ip), port))
    return out


def http(method, url, token=None, body=None, raw=None, headers=None):
    h = dict(headers or {})
    data = raw
    if body is not None:
        data, h["Content-Type"] = json.dumps(body).encode(), "application/json"
    if token:
        h["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, data=data, method=method, headers=h)
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, json.loads(r.read() or b"null")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"null")


def check(cond, what):
    print(("PASS " if cond else "FAIL ") + what)
    if not cond:
        raise SystemExit(1)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("bundle")
    ap.add_argument("--python", default="3.13 3.12 3.11")
    a = ap.parse_args()
    sys.path.insert(0, str(ROOT / "packages" / "core"))
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from argus_core import licensing

    bundle = Path(a.bundle).resolve()
    expected = Path(str(bundle) + ".sha256").read_text().split()[0]
    check(hashlib.sha256(bundle.read_bytes()).hexdigest() == expected, "tarball matches its .sha256")
    with tempfile.TemporaryDirectory() as tmp:
        t = Path(tmp)
        with tarfile.open(bundle) as tf:
            tf.extractall(t, filter="data")
        root = next(p for p in t.iterdir() if p.is_dir())
        r = subprocess.run(["sha256sum", "--quiet", "-c", "SHA256SUMS"], cwd=root, capture_output=True, text=True)
        check(r.returncode == 0, "every file matches SHA256SUMS")

        key = Ed25519PrivateKey.generate()
        keys = t / "test-license-keys.txt"
        keys.write_text(licensing.public_key_line("smoke-test", key.public_key()) + "\n")
        home = t / "home"
        api_port, web_port = free_port(), free_port()
        env = {**os.environ, "ARGUS_WORKSTATION_HOME": str(home), "ARGUS_WORKSTATION_API_PORT": str(api_port),
               "ARGUS_WORKSTATION_WEB_PORT": str(web_port), "ARGUS_WORKSTATION_LICENSE_KEYS": str(keys), "ARGUS_WORKSTATION_PYTHON": a.python}
        for k in ("PYTHONPATH", "ARGUS_ENV", "ARGUS_DATA_DIR", "ARGUS_AUTH"):
            env.pop(k, None)
        launcher = str(root / "bin" / "argus-workstation")

        def run(*args):
            return subprocess.run([launcher, *args], env=env, capture_output=True, text=True, timeout=300)

        r = run("init")
        check(r.returncode == 0, f"init (stderr: {r.stderr.strip()[:300]})")
        secrets = home / "secrets"
        pw = {n: (secrets / f"{n}-password").read_text().strip() for n in ("admin", "examiner", "runner")}
        check(all(stat.S_IMODE((secrets / f).stat().st_mode) == 0o600 for f in os.listdir(secrets)), "secret files are 0600")
        check(stat.S_IMODE(home.stat().st_mode) == 0o700, "data folder is 0700")
        check(not any(p in r.stdout + r.stderr for p in pw.values()), "init prints no password")
        check(run("init").returncode != 0, "a second init is refused")
        try:
            r = run("start", "--no-browser")
            check(r.returncode == 0, f"start (stderr: {r.stderr.strip()[:300]}; api log: "
                                      f"{(home / 'logs' / 'api.log').read_text()[-500:] if (home / 'logs' / 'api.log').exists() else ''})")
            web, api = f"http://127.0.0.1:{web_port}", f"http://127.0.0.1:{api_port}"
            st, health = http("GET", web + "/api/health")
            check(st == 200 and health["api"]["ready"], "console and API are up")
            listening = listeners({api_port, web_port})
            check(len(listening) >= 2 and all(addr in ("127.0.0.1", "::1") for addr, _ in listening),
                  f"listening on loopback only {sorted(listening)}")

            st, ex = http("POST", api + "/v1/auth/login", body={"username": "examiner", "password": pw["examiner"]})
            check(st == 200, "examiner signs in")
            st, lic = http("GET", api + "/v1/license", ex["token"])
            check(st == 200 and lic["state"] == "unlicensed" and not lic["writable"], "no licence: read-only")
            st, err = http("POST", api + "/v1/cases", ex["token"], body={"name": "before licence"})
            check(st == 403, f"case creation refused without a licence ({st})")

            now = datetime.now(timezone.utc).replace(microsecond=0)
            doc = licensing.sign({"license_id": "SMOKE-1", "customer": "Smoke test", "plan": "individual", "deployment": "workstation",
                                  "issued_at": now.isoformat(), "not_before": (now - timedelta(minutes=1)).isoformat(),
                                  "not_after": (now + timedelta(days=30)).isoformat()}, key, "smoke-test")
            st, ad = http("POST", api + "/v1/auth/login", body={"username": "admin", "password": pw["admin"]})
            check(st == 200, "administrator signs in")
            st, lic = http("POST", api + "/v1/license", ad["token"], body={"document": json.dumps(doc)})
            check(st == 200 and lic["writable"], f"licence installed ({st} {lic if st != 200 else ''})")
            check(lic["usage"]["seats_used"] == 1 and lic["usage"]["seats_licensed"] == 1,
                  f"the runner's service account takes no seat (seats {lic['usage']})")
            st, case = http("POST", api + "/v1/cases", ex["token"], body={"name": "workstation smoke"})
            check(st == 201, "examiner creates a case")
            data = b"workstation smoke evidence\n" * 100
            st, ev = http("POST", f"{api}/v1/cases/{case['id']}/evidence?filename=note.txt", ex["token"], raw=data,
                          headers={"Content-Type": "application/octet-stream"})
            check(st == 201 and ev["sha256"] == hashlib.sha256(data).hexdigest(), "evidence ingested with the right SHA-256")
            r = run("status")
            rlog = home / "logs" / "runner.log"
            check(r.returncode == 0 and "runner: running" in r.stdout,
                  f"status: api, runner and console running ({r.stdout.strip()}; runner log: {rlog.read_text()[-1500:] if rlog.exists() else ''})")
        finally:
            r = run("stop")
        check(r.returncode == 0, "stop")
        left = subprocess.run(["pgrep", "-f", str(root)], capture_output=True, text=True).stdout.split()
        check(not left, f"no process left behind {left}")
        subprocess.run(["chmod", "-R", "u+w", str(t)], check=False)
    print("workstation smoke test passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
