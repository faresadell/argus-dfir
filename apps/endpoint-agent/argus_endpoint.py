#!/usr/bin/env python3
"""ARGUS reference endpoint agent: enrolls with an ARGUS server and runs signed COLLECTION jobs. docs/ENDPOINTS.md.

What it does, and nothing else:
  * reads files that match the globs of a collection profile from its OWN local catalogue (deploy/collectors/*.yml), hashes each into a
    private spool file and uploads it to the server;
  * runs a job only if the job is signed by the job key pinned at enrollment, is addressed to this endpoint, has not expired, and names a
    profile whose SHA-256 and version match the local copy.

  * when a profile switches on a SNAPSHOT (`process_list` or `network_connections`, Linux), builds that record itself from /proc (process
    stat, status, cmdline and the exe/cwd links; /proc/net/{tcp,tcp6,udp,udp6} and the socket links under /proc/<pid>/fd, all read with
    read/readlink) and uploads it as one JSON file. No command is run, and process environments and file contents are never read.

What it never does: execute anything (commands, scripts, evidence), follow symbolic links, read special files, open a listening socket, or
talk to any host but the configured server. Plain HTTP is refused except to a loopback address (local testing).

Dependencies: Python 3.9+, `cryptography` (Ed25519 verification) and PyYAML (catalogue). Usage:
  argus_endpoint.py enroll --server https://argus.example --token aet_... [--ca ca.pem] [--job-key <base64>] [--state DIR]
  argus_endpoint.py run [--once] [--interval 60] [--state DIR] [--catalog DIR] [--root DIR]
`--root` collects from a mounted file system (for example a disk image mounted read-only) instead of the live system: every profile path is
read under that directory. The logical path reported to the server stays the path the profile names."""
from __future__ import annotations

import argparse
import base64
import glob as globmod
import hashlib
import ipaddress
import json
import os
import platform
import socket
import ssl
import stat
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

AGENT_VERSION = "1.0.0"
JOB_FORMAT = "argus-collection-job/1"
DEFAULT_CATALOG = Path(__file__).resolve().parents[2] / "deploy" / "collectors"
CHUNK = 1 << 20
SNAPSHOT_PREFIX = "snapshot:"
PROC_MAX = 8192                 # processes recorded at most
CMDLINE_MAX = 4096              # bytes of one command line kept


class AgentError(Exception):
    pass


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def this_os() -> str:
    return {"linux": "linux", "win32": "windows", "darwin": "macos"}.get(sys.platform, sys.platform)


# ---- transport --------------------------------------------------------------------------------------------------------------------
class Client:
    def __init__(self, server: str, ca: str | None = None, credential: str | None = None):
        u = urllib.parse.urlsplit(server)
        if u.scheme not in ("https", "http") or not u.hostname or u.path not in ("", "/") or u.query or u.username:
            raise AgentError("server must be https://host[:port]")
        if u.scheme == "http":
            try:
                loop = u.hostname == "localhost" or ipaddress.ip_address(u.hostname).is_loopback
            except ValueError:
                loop = False
            if not loop:
                raise AgentError("plain HTTP is only allowed to a loopback address; use https")
        self.base = f"{u.scheme}://{u.netloc}"
        self.credential = credential
        self.ctx = ssl.create_default_context(cafile=ca) if u.scheme == "https" else None

    def request(self, method: str, path: str, *, body=None, data=None, length=None, params=None, timeout=120):
        url = self.base + path + (("?" + urllib.parse.urlencode(params)) if params else "")
        headers = {"User-Agent": f"argus-endpoint/{AGENT_VERSION}", "Accept": "application/json"}
        if self.credential:
            headers["Authorization"] = f"Bearer {self.credential}"
        if body is not None:
            data = canonical(body)
            headers["Content-Type"] = "application/json"
        elif data is not None:
            headers["Content-Type"] = "application/octet-stream"
            headers["Content-Length"] = str(length)
        req = urllib.request.Request(url, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=timeout, context=self.ctx) as r:
                raw = r.read(4 << 20)
                return json.loads(raw) if raw else None
        except urllib.error.HTTPError as e:
            try:
                msg = json.loads(e.read(65536))["error"]["message"]
            except Exception:  # noqa: BLE001
                msg = e.reason
            raise AgentError(f"HTTP {e.code}: {msg}") from None
        except (urllib.error.URLError, OSError) as e:
            raise AgentError(f"cannot reach the server: {getattr(e, 'reason', e)}") from None


# ---- state --------------------------------------------------------------------------------------------------------------------------
def state_path(d: str) -> Path:
    return Path(d) / "agent-state.json"


def save_state(d: str, st: dict) -> None:
    p = Path(d)
    p.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(p, 0o700)
    tmp = p / ".agent-state.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(st, f)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, state_path(d))


def load_state(d: str) -> dict:
    p = state_path(d)
    if not p.exists():
        raise AgentError(f"not enrolled (no {p}); run `enroll` first")
    if os.name == "posix" and p.stat().st_mode & 0o077:
        raise AgentError(f"{p} must not be readable by group or others (chmod 600)")
    return json.loads(p.read_text())


# ---- catalogue -----------------------------------------------------------------------------------------------------------------------
def load_catalog(d: Path) -> dict:
    import yaml
    out = {}
    for f in sorted(Path(d).glob("*.yml")):
        raw = f.read_bytes()
        p = yaml.safe_load(raw)
        out[p["id"]] = {"profile": p, "sha256": hashlib.sha256(raw).hexdigest()}
    if not out:
        raise AgentError(f"no collection profiles in {d}")
    return out


def verify_job(pub_b64: str, job: dict, sig_b64: str) -> bool:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    try:
        Ed25519PublicKey.from_public_bytes(base64.b64decode(pub_b64)).verify(base64.b64decode(sig_b64), canonical(job))
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def check_job(st: dict, catalog: dict, item: dict) -> dict:
    """Returns the local catalogue entry the job may run, or raises with the reason it must not."""
    job, sig = item.get("job"), item.get("signature")
    if not isinstance(job, dict) or not isinstance(sig, str) or not verify_job(st["job_public_key"], job, sig):
        raise AgentError("signature does not verify against the pinned job key")
    if job.get("format") != JOB_FORMAT or job.get("endpoint_id") != st["endpoint_id"]:
        raise AgentError("job is not addressed to this endpoint")
    exp = datetime.fromisoformat(str(job.get("expires_at")).replace("Z", "+00:00"))
    if exp <= datetime.now(timezone.utc):
        raise AgentError("job has expired")
    entry = catalog.get(job.get("profile_id"))
    if entry is None:
        raise AgentError(f"profile {job.get('profile_id')!r} is not in this agent's catalogue")
    if entry["sha256"] != job.get("profile_sha256") or str(entry["profile"]["version"]) != job.get("profile_version"):
        raise AgentError("the server's profile definition differs from this agent's copy; update the agent or the server")
    if entry["profile"]["platform"] != this_os() and not st.get("_root_override"):
        raise AgentError(f"profile is for {entry['profile']['platform']}")
    return entry


# ---- collection -----------------------------------------------------------------------------------------------------------------------
def fs_pattern(g: str, root: str | None) -> str:
    if not root:
        return g
    rel = g.replace(":", "", 1) if len(g) > 1 and g[1] == ":" else g.lstrip("/")       # C:/x -> C/x under the root
    return os.path.join(globmod.escape(os.path.abspath(root)), *rel.split("/"))


def logical_path(fs: str, g: str, root: str | None) -> str:
    if not root:
        return fs.replace(os.sep, "/")
    rel = os.path.relpath(fs, os.path.abspath(root)).replace(os.sep, "/")
    if len(g) > 1 and g[1] == ":":
        drive, _, rest = rel.partition("/")
        return f"{drive}:/{rest}"
    return "/" + rel


def spool_copy(fs: str, spool_dir: str, max_bytes: int) -> tuple:
    """Copy an open file into a private spool while hashing: what is uploaded is exactly what was hashed, even if the source keeps changing."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    fd = os.open(fs, flags)
    with os.fdopen(fd, "rb") as src:
        if not stat.S_ISREG(os.fstat(src.fileno()).st_mode):
            raise AgentError("not a regular file")
        h, n = hashlib.sha256(), 0
        tfd, tpath = tempfile.mkstemp(dir=spool_dir, prefix="col-")
        try:
            with os.fdopen(tfd, "wb") as dst:
                while True:
                    b = src.read(CHUNK)
                    if not b:
                        break
                    n += len(b)
                    if n > max_bytes:
                        raise AgentError("exceeds the profile's max_file_bytes")
                    h.update(b)
                    dst.write(b)
            return tpath, h.hexdigest(), n
        except BaseException:
            os.unlink(tpath)
            raise


# ---- snapshots: fixed, read-only records built by the agent (never commands) ---------------------------------------------------------
def _read(path: str, n: int = 65536) -> bytes:
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(fd, "rb") as f:
        return f.read(n)


def process_list(proc: str = "/proc") -> dict:
    """One record per process from procfs. Fields that cannot be read (another user's process without privilege, a process that exited while
    being read) are left null with the reason, never filled in. Times are UTC, computed from the boot time and the start tick count."""
    taken = datetime.now(timezone.utc)
    errors: list = []
    btime = None
    try:
        for ln in _read(os.path.join(proc, "stat")).decode("ascii", "replace").splitlines():
            if ln.startswith("btime "):
                btime = int(ln.split()[1])
    except (OSError, ValueError) as e:
        errors.append(f"boot time unavailable: {getattr(e, 'strerror', None) or e}")
    tick = os.sysconf("SC_CLK_TCK") if hasattr(os, "sysconf") else 100
    pids = sorted(int(d) for d in os.listdir(proc) if d.isdigit())
    out = []
    for pid in pids[:PROC_MAX]:
        base = os.path.join(proc, str(pid))
        rec = {"pid": pid, "ppid": None, "uid": None, "name": None, "state": None, "start_time": None, "exe": None, "exe_error": None, "cwd": None,
               "cmdline": [], "cmdline_truncated": False, "threads": None}
        try:
            st = _read(os.path.join(base, "stat")).decode("utf-8", "replace")
            l, r = st.find("("), st.rfind(")")
            rec["name"] = st[l + 1:r][:64]
            f = st[r + 2:].split()
            rec["state"], rec["ppid"] = f[0], int(f[1])
            if btime is not None:
                rec["start_time"] = datetime.fromtimestamp(btime + int(f[19]) / tick, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            for ln in _read(os.path.join(base, "status")).decode("utf-8", "replace").splitlines():
                if ln.startswith("Uid:"):
                    rec["uid"] = int(ln.split()[1])
                elif ln.startswith("Threads:"):
                    rec["threads"] = int(ln.split()[1])
            raw = _read(os.path.join(base, "cmdline"), CMDLINE_MAX + 1)
            rec["cmdline_truncated"] = len(raw) > CMDLINE_MAX
            rec["cmdline"] = [a.decode("utf-8", "replace") for a in raw[:CMDLINE_MAX].split(b"\0") if a][:256]
        except FileNotFoundError:
            continue                                                   # exited while being read: not recorded
        except (OSError, ValueError, IndexError) as e:
            rec["exe_error"] = rec["exe_error"] or f"partial: {getattr(e, 'strerror', None) or e}"
        for k in ("exe", "cwd"):
            try:
                rec[k] = os.readlink(os.path.join(base, k))[:1024]
            except OSError as e:
                if k == "exe":
                    rec["exe_error"] = rec["exe_error"] or (e.strerror or "unreadable")
        out.append(rec)
    return {"format": "argus.process_list/1", "host": socket.gethostname()[:255], "taken_at": taken.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "boot_time": datetime.fromtimestamp(btime, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if btime is not None else None,
            "kernel": platform.release()[:100], "source": "procfs", "agent_version": AGENT_VERSION, "euid": os.geteuid() if hasattr(os, "geteuid") else None,
            "truncated": len(pids) > PROC_MAX, "processes_seen": len(pids), "errors": errors[:20], "processes": out}


_TCP_STATES = {"01": "ESTABLISHED", "02": "SYN_SENT", "03": "SYN_RECV", "04": "FIN_WAIT1", "05": "FIN_WAIT2", "06": "TIME_WAIT", "07": "CLOSE",
               "08": "CLOSE_WAIT", "09": "LAST_ACK", "0A": "LISTEN", "0B": "CLOSING", "0C": "NEW_SYN_RECV"}
CONN_MAX = 20000


def _hex_addr(h: str, v6: bool) -> tuple:
    ip, port = h.split(":")
    raw = bytes.fromhex(ip)
    if v6:                                                     # four little-endian 32-bit words
        raw = b"".join(raw[i:i + 4][::-1] for i in range(0, 16, 4))
        a = ipaddress.IPv6Address(raw)
        a = a.ipv4_mapped or a
    else:
        a = ipaddress.IPv4Address(raw[::-1])
    return str(a), int(port, 16)


def network_connections(proc: str = "/proc") -> dict:
    """Sockets from /proc/net and, where the agent may read /proc/<pid>/fd, the owning process. Owners it cannot see stay null (counted)."""
    owners: dict = {}
    for d in os.listdir(proc):
        if not d.isdigit():
            continue
        try:
            fds = os.listdir(os.path.join(proc, d, "fd"))
        except OSError:
            continue
        for fd in fds:
            try:
                t = os.readlink(os.path.join(proc, d, "fd", fd))
            except OSError:
                continue
            if t.startswith("socket:["):
                owners.setdefault(t[8:-1], int(d))
    names: dict = {}

    def who(pid):
        if pid not in names:
            rec = {"pid": pid, "name": None, "exe": None}
            try:
                st = _read(os.path.join(proc, str(pid), "stat")).decode("utf-8", "replace")
                rec["name"] = st[st.find("(") + 1:st.rfind(")")][:64]
                rec["exe"] = os.readlink(os.path.join(proc, str(pid), "exe"))[:1024]
            except OSError:
                pass
            names[pid] = rec
        return names[pid]

    conns, errors = [], []
    for proto in ("tcp", "tcp6", "udp", "udp6"):
        try:
            lines = _read(os.path.join(proc, "net", proto), 64 << 20).decode("ascii", "replace").splitlines()[1:]
        except OSError as e:
            errors.append(f"{proto}: {e.strerror}")
            continue
        for ln in lines:
            f = ln.split()
            if len(f) < 10 or len(conns) >= CONN_MAX:
                continue
            try:
                (la, lp), (ra, rp) = _hex_addr(f[1], proto.endswith("6")), _hex_addr(f[2], proto.endswith("6"))
            except (ValueError, IndexError):
                continue
            state = _TCP_STATES.get(f[3].upper(), f[3]) if proto.startswith("tcp") else ("UNCONN" if rp == 0 else "CONNECTED")
            pid = owners.get(f[9])
            conns.append({"proto": proto, "local_ip": la, "local_port": lp, "remote_ip": ra, "remote_port": rp, "state": state,
                          "uid": int(f[7]) if f[7].isdigit() else None, "inode": f[9], "process": who(pid) if pid is not None else None})
    return {"format": "argus.network_connections/1", "host": socket.gethostname()[:255], "taken_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "kernel": platform.release()[:100], "source": "procfs", "agent_version": AGENT_VERSION, "euid": os.geteuid() if hasattr(os, "geteuid") else None,
            "truncated": len(conns) >= CONN_MAX, "unowned": sum(1 for c in conns if c["process"] is None), "errors": errors[:20], "connections": conns}


SNAPSHOTS = {"process_list": process_list, "network_connections": network_connections}


def take_snapshot(name: str, root: str | None, spool_dir: str, max_bytes: int) -> tuple:
    if root:
        raise AgentError("a snapshot describes the live system and is not taken with --root")
    fn = SNAPSHOTS.get(name)
    if fn is None or this_os() != "linux":
        raise AgentError(f"snapshot {name!r} is not implemented on {this_os()}")
    body = json.dumps(fn(), ensure_ascii=False, separators=(",", ":")).encode("utf-8")      # 'format' stays the first key
    if len(body) > max_bytes:
        raise AgentError("exceeds the profile's max_file_bytes")
    tfd, tpath = tempfile.mkstemp(dir=spool_dir, prefix="snap-")
    with os.fdopen(tfd, "wb") as f:
        f.write(body)
    return tpath, hashlib.sha256(body).hexdigest(), len(body)


def run_job(client: Client, st: dict, entry: dict, item: dict, root: str | None, spool_dir: str) -> dict:
    job, prof = item["job"], entry["profile"]
    already = {u["path"]: u["sha256"] for u in item.get("uploaded") or []}
    collected = [{"path": p, "sha256": s} for p, s in already.items()]
    skipped, errors = [], []
    total = 0
    count = len(collected)
    seen = set(already)
    for it in prof["items"]:
        g = it["glob"]
        matches = sorted(set(globmod.glob(fs_pattern(g, root))))
        if not matches:
            skipped.append({"glob": g, "reason": "no matching file"})
            continue
        for fs in matches:
            lp = logical_path(fs, g, root)
            if lp in seen:
                continue
            seen.add(lp)
            try:
                lst = os.lstat(fs)
            except OSError as e:
                errors.append({"path": lp, "reason": f"cannot stat: {e.strerror}"})
                continue
            if stat.S_ISLNK(lst.st_mode):
                skipped.append({"path": lp, "reason": "symbolic link (not followed)"})
                continue
            if not stat.S_ISREG(lst.st_mode):
                skipped.append({"path": lp, "reason": "not a regular file"})
                continue
            if lst.st_size > prof["max_file_bytes"]:
                skipped.append({"path": lp, "reason": "exceeds the profile's max_file_bytes"})
                continue
            if count + 1 > prof["max_files"] or total + lst.st_size > prof["max_total_bytes"]:
                skipped.append({"path": lp, "reason": "profile file-count or total-size limit reached"})
                continue
            try:
                tpath, digest, size = spool_copy(fs, spool_dir, prof["max_file_bytes"])
            except (OSError, AgentError) as e:
                errors.append({"path": lp, "reason": f"cannot read: {getattr(e, 'strerror', None) or e}"})
                continue
            try:
                mtime = datetime.fromtimestamp(lst.st_mtime, timezone.utc).isoformat()
                with open(tpath, "rb") as f:
                    client.request("POST", f"/v1/agent/jobs/{job['job_id']}/artifacts", data=f, length=size,
                                   params={"path": lp, "declared_sha256": digest, "mtime": mtime}, timeout=3600)
                collected.append({"path": lp, "sha256": digest})
                count += 1
                total += size
            except AgentError as e:
                errors.append({"path": lp, "reason": f"upload refused: {e}"})
            finally:
                os.unlink(tpath)
    for name in prof.get("snapshots") or []:
        lp = f"{SNAPSHOT_PREFIX}{name}.json"
        if lp in seen:
            continue
        if count + 1 > prof["max_files"]:
            skipped.append({"path": lp, "reason": "profile file-count or total-size limit reached"})
            continue
        try:
            tpath, digest, size = take_snapshot(name, root, spool_dir, prof["max_file_bytes"])
        except (OSError, AgentError) as e:
            errors.append({"path": lp, "reason": f"snapshot not taken: {getattr(e, 'strerror', None) or e}"})
            continue
        try:
            if total + size > prof["max_total_bytes"]:
                skipped.append({"path": lp, "reason": "profile file-count or total-size limit reached"})
                continue
            with open(tpath, "rb") as f:
                client.request("POST", f"/v1/agent/jobs/{job['job_id']}/artifacts", data=f, length=size,
                               params={"path": lp, "declared_sha256": digest, "mtime": datetime.now(timezone.utc).isoformat()}, timeout=3600)
            collected.append({"path": lp, "sha256": digest})
            count += 1
            total += size
        except AgentError as e:
            errors.append({"path": lp, "reason": f"upload refused: {e}"})
        finally:
            os.unlink(tpath)
    return client.request("POST", f"/v1/agent/jobs/{job['job_id']}/complete",
                          body={"collected": collected, "skipped": skipped, "errors": errors})


# ---- commands --------------------------------------------------------------------------------------------------------------------------
def cmd_enroll(a) -> int:
    c = Client(a.server, a.ca)
    r = c.request("POST", "/v1/agent/enroll", body={"token": a.token, "hostname": a.hostname or socket.gethostname(), "os": this_os(),
                                                     "arch": platform.machine() or "unknown", "agent_version": AGENT_VERSION})
    if a.job_key and r["job_public_key"] != a.job_key:
        raise AgentError("the server's job key differs from the one given with --job-key; not enrolling")
    save_state(a.state, {"server": c.base, "ca": a.ca, "endpoint_id": r["endpoint_id"], "credential": r["credential"],
                         "job_public_key": r["job_public_key"]})
    print(f"enrolled as endpoint {r['endpoint_id']}; state written to {state_path(a.state)}")
    return 0


def cmd_run(a) -> int:
    st = load_state(a.state)
    if a.root:
        st["_root_override"] = True
    catalog = load_catalog(Path(a.catalog))
    c = Client(st["server"], st.get("ca"), st["credential"])
    spool = Path(a.state) / "spool"
    spool.mkdir(mode=0o700, exist_ok=True)
    while True:
        c.request("POST", "/v1/agent/heartbeat", body={"agent_version": AGENT_VERSION, "info": {"os_release": platform.release()[:100]}})
        for item in c.request("GET", "/v1/agent/jobs") or []:
            jid = (item.get("job") or {}).get("job_id", "?")
            try:
                entry = check_job(st, catalog, item)
            except AgentError as e:
                print(f"job {jid}: refused: {e}", file=sys.stderr)
                continue
            r = run_job(c, st, entry, item, a.root, str(spool))
            print(f"job {jid}: {r.get('state')} ({len(r.get('artifacts') or [])} file(s))")
        if a.once:
            return 0
        time.sleep(a.interval)


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="argus_endpoint", description=__doc__.split("\n\n")[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    e = sub.add_parser("enroll")
    e.add_argument("--server", required=True)
    e.add_argument("--token", required=True)
    e.add_argument("--ca")
    e.add_argument("--job-key", help="pin: the job public key shown when the enrollment token was created")
    e.add_argument("--hostname")
    e.add_argument("--state", default=os.environ.get("ARGUS_ENDPOINT_STATE", "/var/lib/argus-endpoint"))
    r = sub.add_parser("run")
    r.add_argument("--once", action="store_true")
    r.add_argument("--interval", type=int, default=60)
    r.add_argument("--state", default=os.environ.get("ARGUS_ENDPOINT_STATE", "/var/lib/argus-endpoint"))
    r.add_argument("--catalog", default=str(DEFAULT_CATALOG))
    r.add_argument("--root", help="collect from this mounted file system instead of the live one")
    a = p.parse_args(argv)
    try:
        return cmd_enroll(a) if a.cmd == "enroll" else cmd_run(a)
    except AgentError as ex:
        print(f"error: {ex}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
