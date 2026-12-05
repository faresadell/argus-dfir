"""Signed case export bundles: build, sign and verify.

A bundle is a ZIP file:
  manifest.json      format, case id, creation time and actor, SHA-256 and size of every other file, what was omitted and why,
                     and the signing key's fingerprint
  manifest.sig       Ed25519 signature over the exact bytes of manifest.json (base64)
  signing-key.pub    the public key (PEM). A recipient must compare its fingerprint with one obtained OUT OF BAND (for example from
                     the producing organisation's letter or website): a key inside a bundle proves nothing about who made it.
  ...                the exported records (JSON) and VERIFY.txt

The signing key belongs to the deployment (the customer), never to the vendor: `python -m argus_core.export keygen` creates one.
Evidence bytes are NOT included; the manifest lists each item's SHA-256 so a recipient can check their own copies (`verify --evidence-dir`).

  python -m argus_core.export keygen --out /etc/argus/export-signing.pem
  python -m argus_core.export verify bundle.zip [--fingerprint HEX] [--evidence-dir DIR]

Verification needs only Python and the `cryptography` package; it never executes anything from the bundle."""
from __future__ import annotations

import argparse
import base64
import hashlib
import io
import json
import os
import stat
import sys
import zipfile
from pathlib import Path, PurePosixPath
from typing import Optional

from .errors import ConfigError, ValidationError

FORMAT = "argus-case-export/1"
RESERVED = ("manifest.json", "manifest.sig", "signing-key.pub")
MAX_MEMBERS = 100_000
MAX_MEMBER_BYTES = 512 * 1024 * 1024
_FIXED_TIME = (1980, 1, 1, 0, 0, 0)   # ZIP timestamps carry no information; the manifest records the real creation time


def fingerprint(public_key) -> str:
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    return hashlib.sha256(public_key.public_bytes(Encoding.Raw, PublicFormat.Raw)).hexdigest()


def _read_private_file(path: str) -> bytes:
    """Owner-only regular file, not a symlink (the same rules as every other ARGUS secret file)."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError as e:
        raise ConfigError(f"export signing key {path!r} cannot be opened ({type(e).__name__})") from e
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ConfigError("export signing key must be a regular file")
        if st.st_mode & 0o077:
            raise ConfigError("export signing key must not be readable by group or others (chmod 600)")
        with os.fdopen(fd, "rb", closefd=False) as f:
            return f.read(65536)
    finally:
        os.close(fd)


class ExportSigner:
    def __init__(self, private_key) -> None:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        if not isinstance(private_key, Ed25519PrivateKey):
            raise ConfigError("the export signing key must be an Ed25519 private key")
        self._key = private_key
        self.public_key = private_key.public_key()
        self.fingerprint = fingerprint(self.public_key)

    @classmethod
    def from_file(cls, path: str) -> "ExportSigner":
        from cryptography.hazmat.primitives.serialization import load_pem_private_key
        try:
            key = load_pem_private_key(_read_private_file(path), password=None)
        except (ValueError, TypeError) as e:
            raise ConfigError(f"export signing key {path!r} is not an unencrypted PEM private key") from e
        return cls(key)

    def sign(self, data: bytes) -> bytes:
        return self._key.sign(data)

    def public_pem(self) -> bytes:
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
        return self.public_key.public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)

    def __repr__(self) -> str:
        return f"ExportSigner(fingerprint={self.fingerprint})"


def _safe_member(name: str) -> bool:
    p = PurePosixPath(name)
    return (bool(name) and not name.startswith("/") and "\\" not in name and ".." not in p.parts and name == str(p)
            and all(0x20 <= ord(ch) < 0x7f for ch in name))


def build(files: dict, meta: dict, signer: ExportSigner) -> tuple[bytes, str]:
    """files: {path: bytes}. Returns (zip bytes, SHA-256 of manifest.json). Deterministic for the same input."""
    for name in files:
        if name in RESERVED or not _safe_member(name):
            raise ValidationError(f"invalid bundle member name: {name!r}")
    entries = [{"path": n, "sha256": hashlib.sha256(b).hexdigest(), "size": len(b)} for n, b in sorted(files.items())]
    manifest = {"format": FORMAT, **meta, "files": entries,
                "signing_key": {"algorithm": "Ed25519", "fingerprint_sha256": signer.fingerprint}}
    mbytes = json.dumps(manifest, sort_keys=True, ensure_ascii=False, indent=1).encode("utf-8") + b"\n"
    sig = base64.b64encode(signer.sign(mbytes)) + b"\n"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as z:
        for name, data in [("manifest.json", mbytes), ("manifest.sig", sig), ("signing-key.pub", signer.public_pem()),
                           *sorted(files.items())]:
            info = zipfile.ZipInfo(name, date_time=_FIXED_TIME)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            z.writestr(info, data)
    return buf.getvalue(), hashlib.sha256(mbytes).hexdigest()


def verify(path_or_bytes, *, expected_fingerprint: Optional[str] = None, evidence_dir: Optional[str] = None) -> dict:
    """Checks the signature, every file's hash and size, that no file is missing or unlisted, and (optionally) the key fingerprint
    and local evidence copies. Never extracts to disk and never executes bundle content. Returns a report; `ok` is the verdict."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.hazmat.primitives.serialization import load_pem_public_key
    problems, notes = [], []
    src = io.BytesIO(path_or_bytes) if isinstance(path_or_bytes, (bytes, bytearray)) else path_or_bytes
    try:
        z = zipfile.ZipFile(src)
    except (zipfile.BadZipFile, OSError) as e:
        return {"ok": False, "problems": [f"not a readable ZIP file ({type(e).__name__})"], "notes": []}
    with z:
        infos = z.infolist()
        if len(infos) > MAX_MEMBERS:
            return {"ok": False, "problems": ["too many members"], "notes": []}
        names = [i.filename for i in infos]
        if len(names) != len(set(names)):
            problems.append("duplicate member names")
        for i in infos:
            if not _safe_member(i.filename) or i.is_dir():
                problems.append(f"unsafe member name {i.filename!r}")
            if i.file_size > MAX_MEMBER_BYTES:
                problems.append(f"member {i.filename!r} is too large")
        if problems:
            return {"ok": False, "problems": problems, "notes": notes}
        for req in RESERVED:
            if req not in names:
                return {"ok": False, "problems": [f"{req} is missing"], "notes": notes}
        mbytes = z.read("manifest.json")
        try:
            pub = load_pem_public_key(z.read("signing-key.pub"))
            if not isinstance(pub, Ed25519PublicKey):
                raise ValueError("not Ed25519")
            pub.verify(base64.b64decode(z.read("manifest.sig").strip(), validate=True), mbytes)
        except InvalidSignature:
            return {"ok": False, "problems": ["the signature does not match manifest.json"], "notes": notes}
        except (ValueError, TypeError) as e:
            return {"ok": False, "problems": [f"signature or public key unreadable ({type(e).__name__})"], "notes": notes}
        fp = fingerprint(pub)
        manifest = json.loads(mbytes)
        if manifest.get("format") != FORMAT:
            problems.append(f"unknown format {manifest.get('format')!r}")
        if manifest.get("signing_key", {}).get("fingerprint_sha256") != fp:
            problems.append("the manifest names a different signing key than signing-key.pub")
        if expected_fingerprint:
            if fp != expected_fingerprint.strip().lower().replace(":", ""):
                problems.append("the signing key is NOT the expected one (fingerprint differs)")
        else:
            notes.append("no --fingerprint given: the signature is valid for the key inside the bundle; confirm its fingerprint out of band")
        listed = {e["path"]: e for e in manifest.get("files", [])}
        for name in names:
            if name not in RESERVED and name not in listed:
                problems.append(f"{name} is not listed in the manifest")
        for name, e in listed.items():
            if name not in names:
                problems.append(f"{name} is listed but missing")
                continue
            data = z.read(name)
            if len(data) != e["size"] or hashlib.sha256(data).hexdigest() != e["sha256"]:
                problems.append(f"{name} does not match its manifest hash")
        evidence_checked = 0
        if evidence_dir:
            by_hash = {}
            for p in Path(evidence_dir).rglob("*"):
                if p.is_file() and not p.is_symlink():
                    h = hashlib.sha256()
                    with open(p, "rb") as f:
                        for chunk in iter(lambda: f.read(1 << 20), b""):
                            h.update(chunk)
                    by_hash.setdefault(h.hexdigest(), str(p))
            ev = json.loads(z.read("evidence.json")) if "evidence.json" in names else []
            for item in ev:
                evidence_checked += 1
                if item.get("sha256") not in by_hash:
                    problems.append(f"no file in {evidence_dir} has the SHA-256 of evidence {item.get('id')} ({item.get('original_filename')})")
    return {"ok": not problems, "problems": problems, "notes": notes, "fingerprint_sha256": fp, "case_id": manifest.get("case_id"),
            "created_at": manifest.get("created_at"), "files_checked": len(listed), "evidence_files_checked": evidence_checked,
            "manifest_sha256": hashlib.sha256(mbytes).hexdigest()}


def keygen(out: str) -> str:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat
    key = Ed25519PrivateKey.generate()
    pem = key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(pem)
    return fingerprint(key.public_key())


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m argus_core.export", description="ARGUS signed case export bundles")
    sub = ap.add_subparsers(dest="cmd", required=True)
    k = sub.add_parser("keygen", help="create this deployment's export signing key (Ed25519, file mode 0600; refuses to overwrite)")
    k.add_argument("--out", required=True)
    v = sub.add_parser("verify", help="verify a bundle; exit 0 only if it is intact")
    v.add_argument("bundle")
    v.add_argument("--fingerprint", help="the producer's key fingerprint, obtained out of band")
    v.add_argument("--evidence-dir", help="check that every exported evidence item has a matching file here")
    a = ap.parse_args(argv)
    if a.cmd == "keygen":
        print(json.dumps({"key_file": a.out, "fingerprint_sha256": keygen(a.out)}))
        return 0
    with open(a.bundle, "rb") as f:
        rep = verify(f, expected_fingerprint=a.fingerprint, evidence_dir=a.evidence_dir)
    print(json.dumps(rep, indent=1))
    return 0 if rep["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
