"""Endpoint fleet: collection profiles, enrollment and endpoint credentials, signed collection jobs. docs/ENDPOINTS.md.

What an endpoint can be asked to do is deliberately small:
  * Collection is limited to the reviewed profiles in `deploy/collectors/*.yml`. A profile lists absolute file globs, and only that. It
    has no commands, scripts, registry writes or network actions.
  * The reference agent holds its OWN copy of the catalogue and runs a job only if the profile's SHA-256 matches its copy. A compromised
    or impersonated server therefore cannot widen collection beyond what the agent already ships with.
  * Jobs are signed with the deployment's Ed25519 job key. The agent pins the public key at enrollment and refuses unsigned, altered,
    misaddressed or expired jobs.
  * The agent only reads files. It never executes evidence or anything else, and it opens no listening socket.

Secrets: enrollment tokens and endpoint credentials are random 256-bit values shown once and stored only as SHA-256. The job signing key is
created on first use under the data directory with mode 0600. It is never logged and never leaves the server."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import secrets
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any, Mapping, Optional

from .errors import ValidationError

PLATFORMS = ("linux", "windows", "macos")
DEFAULT_CATALOG = Path(__file__).resolve().parents[3] / "deploy" / "collectors"
JOB_FORMAT = "argus-collection-job/1"
JOB_TTL_HOURS = 24
ENROLL_PREFIX, CRED_PREFIX = "aet_", "aep_"
_ID = re.compile(r"^[a-z0-9_]{3,64}$")
_SEG_OK = re.compile(r"^[^\x00-\x1f]+$")
_DRIVE = re.compile(r"^[A-Za-z]:$")


def new_secret(prefix: str) -> str:
    return prefix + base64.urlsafe_b64encode(secrets.token_bytes(32)).decode().rstrip("=")


def secret_hash(value: str) -> str:
    """SHA-256 of a high-entropy random secret. A slow KDF is unnecessary for 256-bit random values."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def looks_like(prefix: str, value: Any) -> bool:
    return isinstance(value, str) and value.startswith(prefix) and 40 <= len(value) <= 80 and re.fullmatch(r"[A-Za-z0-9_-]+", value) is not None


# ---- profiles --------------------------------------------------------------------------------------------------------------------------
def _segments(pattern: str) -> list:
    return pattern.split("/")


def validate_glob(g: Any, platform: str) -> str:
    if not isinstance(g, str) or not 2 <= len(g) <= 512 or "\\" in g:
        raise ValidationError(f"glob {g!r}: use forward slashes, 2..512 characters")
    segs = _segments(g)
    if platform == "windows":
        if not _DRIVE.match(segs[0]):
            raise ValidationError(f"glob {g!r}: a Windows glob starts with a drive, e.g. C:/")
        segs = segs[1:]
    else:
        if segs[0] != "":
            raise ValidationError(f"glob {g!r}: must be absolute")
        segs = segs[1:]
    if not segs or any(s in ("", ".", "..") or "**" in s or not _SEG_OK.match(s) for s in segs):
        raise ValidationError(f"glob {g!r}: empty, relative, '..' or '**' segments are not allowed")
    if "*" in segs[0] or "?" in segs[0]:
        raise ValidationError(f"glob {g!r}: the first directory must be literal")
    return g


def validate_profile(p: Any, source: str) -> dict:
    if not isinstance(p, Mapping):
        raise ValidationError(f"{source}: a profile is a mapping")
    need = {"id", "version", "title", "platform", "description", "requires_approval", "max_files", "max_file_bytes", "max_total_bytes", "items"}
    if need - set(p):
        raise ValidationError(f"{source}: missing {sorted(need - set(p))}")
    extra = set(p) - need - {"privacy_note", "limitations", "snapshots"}
    if extra:
        raise ValidationError(f"{source}: unknown keys {sorted(extra)}")
    if not isinstance(p["id"], str) or not _ID.match(p["id"]):
        raise ValidationError(f"{source}: bad id")
    if p["platform"] not in PLATFORMS:
        raise ValidationError(f"{source}: platform must be one of {PLATFORMS}")
    if not isinstance(p["requires_approval"], bool):
        raise ValidationError(f"{source}: requires_approval must be true or false")
    for k, lo, hi in (("max_files", 1, 10000), ("max_file_bytes", 1, 4 << 30), ("max_total_bytes", 1, 16 << 30)):
        if isinstance(p[k], bool) or not isinstance(p[k], int) or not lo <= p[k] <= hi:
            raise ValidationError(f"{source}: {k} must be an integer {lo}..{hi}")
    snaps = p.get("snapshots", [])
    if not isinstance(snaps, list) or len(set(map(str, snaps))) != len(snaps) or any(s not in SNAPSHOTS for s in snaps):
        raise ValidationError(f"{source}: snapshots is a list of distinct names from {sorted(SNAPSHOTS)}")
    for s in snaps:
        if p["platform"] not in SNAPSHOTS[s]:
            raise ValidationError(f"{source}: snapshot {s} is implemented only for {SNAPSHOTS[s]}")
    items = p["items"]
    if not isinstance(items, list) or not (0 if snaps else 1) <= len(items) <= 50:
        raise ValidationError(f"{source}: 1..50 items (0..50 when the profile takes a snapshot)")
    for it in items:
        if not isinstance(it, Mapping) or set(it) - {"glob", "description"} or "glob" not in it:
            raise ValidationError(f"{source}: an item is {{glob, description}}")
        validate_glob(it["glob"], p["platform"])
    return dict(p)


def load_catalog(directory: Optional[Path] = None) -> dict:
    """id -> {"profile", "sha256", "file"}. The SHA-256 is over the file bytes: the server and the agent compare it."""
    import yaml
    d = Path(directory) if directory else DEFAULT_CATALOG
    out: dict = {}
    for f in sorted(d.glob("*.yml")):
        raw = f.read_bytes()
        p = validate_profile(yaml.safe_load(raw), f.name)
        if p["id"] in out:
            raise ValidationError(f"{f.name}: duplicate profile id {p['id']}")
        out[p["id"]] = {"profile": p, "sha256": hashlib.sha256(raw).hexdigest(), "file": f.name}
    return out


# A snapshot is a read-only record the agent builds itself, never a command it runs: the agent has a fixed implementation per name, and a profile
# can only switch one on. It is uploaded under an exact logical path that no glob can produce (globs are absolute paths).
SNAPSHOTS = {"process_list": ("linux",), "network_connections": ("linux",)}
SNAPSHOT_PREFIX = "snapshot:"


def snapshot_path(name: str) -> str:
    return f"{SNAPSHOT_PREFIX}{name}.json"


def path_allowed(profile: Mapping, path: Any) -> bool:
    """True when `path` (the logical path on the endpoint, forward slashes) matches one of the profile's globs segment by segment: `*` never
    crosses a directory. Windows paths compare case-insensitively."""
    if isinstance(path, str) and path.startswith(SNAPSHOT_PREFIX):
        return any(path == snapshot_path(s) for s in profile.get("snapshots", []))
    if not isinstance(path, str) or not 2 <= len(path) <= 1024 or "\\" in path or "\x00" in path:
        return False
    segs = _segments(path)
    if any(s in (".", "..") for s in segs) or any(s == "" for s in segs[1:]):
        return False
    win = profile["platform"] == "windows"
    for it in profile["items"]:
        gs = _segments(it["glob"])
        if len(gs) != len(segs):
            continue
        if all(fnmatchcase(s.lower(), g.lower()) if win else fnmatchcase(s, g) for s, g in zip(segs, gs)):
            return True
    return False


# ---- signed jobs ------------------------------------------------------------------------------------------------------------------------
def canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


class JobSigner:
    """The deployment's Ed25519 job-signing key, created on first use (0600, O_EXCL). Only the public key is ever returned."""

    def __init__(self, key_path: Path):
        self.key_path = Path(key_path)
        self._key = None

    def _load(self):
        if self._key is not None:
            return self._key
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        p = self.key_path
        if not p.exists():
            p.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            raw = Ed25519PrivateKey.generate().private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
            try:
                fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            except FileExistsError:
                fd = None                      # another process created it first
            if fd is not None:
                with os.fdopen(fd, "wb") as f:
                    f.write(raw)
                    f.flush()
                    os.fsync(f.fileno())
        st = p.stat()
        if st.st_mode & 0o077:
            raise ValidationError(f"the endpoint job key {p} must not be readable by group or others (chmod 600)")
        data = p.read_bytes()
        if len(data) != 32:
            raise ValidationError(f"the endpoint job key {p} is malformed")
        self._key = Ed25519PrivateKey.from_private_bytes(data)
        return self._key

    def public_key_b64(self) -> str:
        from cryptography.hazmat.primitives import serialization
        pub = self._load().public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        return base64.b64encode(pub).decode()

    def sign(self, body: Mapping) -> str:
        return base64.b64encode(self._load().sign(canonical(body))).decode()


def job_body(job_id: str, endpoint_id: str, entry: Mapping, issued_at: str, expires_at: str) -> dict:
    p = entry["profile"]
    return {"format": JOB_FORMAT, "job_id": job_id, "endpoint_id": endpoint_id, "profile_id": p["id"], "profile_version": str(p["version"]),
            "profile_sha256": entry["sha256"], "issued_at": issued_at, "expires_at": expires_at}


def verify_job(public_key_b64: str, body: Mapping, signature_b64: str) -> bool:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    try:
        Ed25519PublicKey.from_public_bytes(base64.b64decode(public_key_b64)).verify(base64.b64decode(signature_b64), canonical(body))
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


# ---- job state ------------------------------------------------------------------------------------------------------------------------
JOB_EVENT_KINDS = ("approved", "rejected", "cancelled", "delivered", "artifact", "completed", "failed")


def job_state(row: Mapping, events: list, now: str) -> dict:
    st = {"state": "pending_approval" if row["requires_approval"] else "ready", "approved_by": None, "decided_at": None, "decision_note": None,
          "delivered_at": None, "finished_at": None, "artifacts": [], "manifest": None, "failure": None, "cancelled_by": None}
    for e in events:
        k, d = e["kind"], e["detail"]
        if k == "approved":
            st.update(state="ready", approved_by=e["actor"], decided_at=e["at"], decision_note=d.get("note") or None)
        elif k == "rejected":
            st.update(state="rejected", approved_by=None, decided_at=e["at"], decision_note=d.get("note"), cancelled_by=e["actor"])
        elif k == "cancelled":
            st.update(state="cancelled", cancelled_by=e["actor"], finished_at=e["at"], decision_note=d.get("note"))
        elif k == "delivered":
            st.update(state="delivered", delivered_at=st["delivered_at"] or e["at"])
        elif k == "artifact":
            st["artifacts"].append({"path": d["path"], "evidence_id": d["evidence_id"], "sha256": d["sha256"], "size_bytes": d["size_bytes"], "at": e["at"]})
        elif k == "completed":
            st.update(state="completed", finished_at=e["at"], manifest=d.get("manifest"))
        elif k == "failed":
            st.update(state="failed", finished_at=e["at"], failure=d.get("reason"), manifest=d.get("manifest"))
    if st["state"] in ("pending_approval", "ready", "delivered") and now >= row["expires_at"]:
        st["state"] = "expired"
    return st
