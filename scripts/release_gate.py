#!/usr/bin/env python3
"""Release attestation and the authoritative release gate (Phase 20). Standard library + the `openssl` and `git` executables only.

  release_gate.py keygen --private PATH --public PATH     new Ed25519 key pair (private key 0600, refused inside the repository, never printed)
  release_gate.py attest --key PRIVATE [--identity ID] [--allow-unverified]
                                                          run the live release-check, then write release/attestation/{manifest.json, manifest.json.sig,
                                                          receipt.json}: a canonical manifest, signed (detached Ed25519) over a domain-separated payload
  release_gate.py verify [--public-key FILE ...] [--trusted-fingerprint sha256:HEX ...] [--revoked-fingerprint sha256:HEX ...] [--allow-unverified]
                                                          THE release gate: the live `capability_registry.py release-check` AND the full attestation check.
                                                          Exit 0 only if both pass. Prints "RELEASE GATE PASSED" last, and only then.
  release_gate.py trust-update [--public PEM --id ID] [--revoked-fingerprint sha256:HEX ...]
                                                          (Phase 22) add a PUBLIC key to / revoke fingerprints in release/trust/trusted_keys.json; edits the file only
  release_gate.py check-attestation [same options]        the attestation check alone (no live tool probe). NOT the release gate.

What a passing `verify` establishes: the committed tree is exactly the tree that was attested (content digest), the attested artifacts
(evidence.json, tool_probe.json, registry.json, receipt.json) are byte-identical to the signed hashes, the signature is by a key that is trusted
and not revoked, the live release-check passes now and its receipt equals the signed one. What it does NOT establish: that the tests ran honestly
(a signer can sign anything), the integrity of the machine that ran them, or protection of untracked dependencies (plugins, perl, libraries, rootfs).
See docs/spec/CAPABILITY_REGISTRY.md, "Release attestation". Nothing here runs at API/loader start-up.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import importlib.util
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

DOMAIN = b"ARGUS-RELEASE-ATTESTATION-v1\n"          # prefixed to the signed bytes: a signature made for another purpose never verifies here
ATT_DIR = "release/attestation"
TRUST_FILE = "release/trust/trusted_keys.json"
MANIFEST, SIGFILE, RECEIPT = "manifest.json", "manifest.json.sig", "receipt.json"
LIMITS = {MANIFEST: 64 * 1024, SIGFILE: 4 * 1024, RECEIPT: 1024 * 1024, TRUST_FILE: 64 * 1024}
SHA = re.compile(r"^[0-9a-f]{64}$")
FPR = re.compile(r"^sha256:[0-9a-f]{64}$")
SCHEMA = 1
TYPE = "argus-release-attestation"
CONTENT_SPEC = "sha256 over `git ls-tree -r -z --full-tree <commit>` entries, excluding paths under release/attestation/"
ARTIFACTS = ("evidence.json", "tool_probe.json", "registry.json", RECEIPT)


class GateError(Exception):
    pass


# ----------------------------------------------------------------------------------------------------------------------------- primitives
def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def canonical(obj) -> bytes:
    """The one serialisation that is signed: sorted keys, no whitespace, ASCII, one trailing newline."""
    return (json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n").encode("ascii")


def run(cmd, cwd=None, data=None, timeout=60):
    try:
        return subprocess.run(cmd, cwd=cwd, input=data, capture_output=True, timeout=timeout, env={**os.environ, "GIT_OPTIONAL_LOCKS": "0", "LC_ALL": "C"})
    except (OSError, subprocess.SubprocessError) as e:
        raise GateError(f"cannot run {cmd[0]}: {type(e).__name__}")


def git(root, *args, data=None) -> bytes:
    r = run(["git", "-C", str(root), *args], data=data)
    if r.returncode != 0:
        raise GateError(f"git {args[0]} failed: {r.stderr.decode('utf-8', 'replace').strip()[:200]}")
    return r.stdout


def read_limited(path: Path, limit: int) -> bytes:
    try:
        if path.is_symlink() or not path.is_file():
            raise GateError(f"{path.name}: not a regular file")
        if path.stat().st_size > limit:
            raise GateError(f"{path.name}: larger than {limit} bytes")
        return path.read_bytes()
    except OSError as e:
        raise GateError(f"{path.name}: cannot be read ({type(e).__name__})")


def pub_fingerprint(pem: bytes) -> str:
    """sha256 of the DER SubjectPublicKeyInfo; only Ed25519 public keys are accepted."""
    if b"PRIVATE" in pem:
        raise GateError("a private key was given where a public key is required")
    t = run(["openssl", "pkey", "-pubin", "-noout", "-text"], data=pem)
    if t.returncode != 0 or b"ED25519" not in t.stdout:
        raise GateError("not a valid Ed25519 public key")
    d = run(["openssl", "pkey", "-pubin", "-outform", "DER"], data=pem)
    if d.returncode != 0 or not d.stdout:
        raise GateError("not a valid Ed25519 public key")
    return "sha256:" + sha256_bytes(d.stdout)


def _tmpdir():
    d = tempfile.mkdtemp(prefix="argus-gate-")
    os.chmod(d, 0o700)
    return Path(d)


def sign_payload(private_key: Path, manifest_bytes: bytes) -> bytes:
    tmp = _tmpdir()
    try:
        (tmp / "payload").write_bytes(DOMAIN + manifest_bytes)
        r = run(["openssl", "pkeyutl", "-sign", "-inkey", str(private_key), "-rawin", "-in", str(tmp / "payload"), "-out", str(tmp / "sig")])
        if r.returncode != 0 or not (tmp / "sig").exists():
            raise GateError("signing failed (wrong key type or an unreadable or encrypted key without a passphrase)")
        return (tmp / "sig").read_bytes()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def verify_signature(public_pem: bytes, manifest_bytes: bytes, sig: bytes) -> bool:
    tmp = _tmpdir()
    try:
        (tmp / "payload").write_bytes(DOMAIN + manifest_bytes)
        (tmp / "sig").write_bytes(sig)
        (tmp / "pub").write_bytes(public_pem)
        r = run(["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", str(tmp / "pub"), "-rawin", "-in", str(tmp / "payload"), "-sigfile", str(tmp / "sig")])
        return r.returncode == 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# ----------------------------------------------------------------------------------------------------------------------------- git binding
def content_digest(root, commit: str) -> str:
    out = git(root, "ls-tree", "-r", "-z", "--full-tree", commit)
    kept = []
    for entry in out.split(b"\0"):
        if not entry:
            continue
        path = entry.split(b"\t", 1)[1].decode("utf-8", "surrogateescape")
        if path == ATT_DIR or path.startswith(ATT_DIR + "/"):
            continue
        kept.append(entry)
    return sha256_bytes(b"\0".join(kept))


def dirty_paths(root, ignore_attestation: bool) -> list:
    out = git(root, "status", "--porcelain=v1", "-z", "--untracked-files=all")
    paths = []
    parts = out.split(b"\0")
    i = 0
    while i < len(parts):
        e = parts[i]
        i += 1
        if len(e) < 4:
            continue
        status, p = e[:2], e[3:].decode("utf-8", "surrogateescape")
        if status[:1] in b"RC":
            i += 1
        if ignore_attestation and (p == ATT_DIR or p.startswith(ATT_DIR + "/")):
            continue
        paths.append(p)
    return sorted(paths)


def head_state(root) -> dict:
    commit = git(root, "rev-parse", "HEAD").decode().strip()
    tree = git(root, "rev-parse", "HEAD^{tree}").decode().strip()
    return {"commit": commit, "tree": tree}


# ----------------------------------------------------------------------------------------------------------------------------- trust
def load_trust(root, trust_file=None) -> dict:
    """{fingerprint: pem}, {revoked fingerprints}. The file lives in the repository, so it only protects against accidental or partial tampering; real
    trust is pinned out of band with --trusted-fingerprint / --public-key."""
    path = Path(trust_file) if trust_file else Path(root) / TRUST_FILE
    raw = read_limited(path, LIMITS[TRUST_FILE])
    try:
        doc = json.loads(raw)
    except ValueError:
        raise GateError("trusted_keys.json is not valid JSON")
    if not isinstance(doc, dict) or set(doc) != {"schema", "keys", "revoked"} or doc["schema"] != 1 or not isinstance(doc["keys"], list) \
            or not isinstance(doc["revoked"], list):
        raise GateError("trusted_keys.json has an unexpected structure")
    keys, revoked = {}, set()
    for k in doc["keys"]:
        if not isinstance(k, dict) or set(k) != {"id", "fingerprint", "public_key_pem"} or not all(isinstance(v, str) for v in k.values()):
            raise GateError("trusted_keys.json: malformed key entry")
        fpr = pub_fingerprint(k["public_key_pem"].encode("ascii", "replace"))
        if fpr != k["fingerprint"]:
            raise GateError(f"trusted_keys.json: the fingerprint of key {k['id']!r} does not match its public key")
        keys[fpr] = k["public_key_pem"].encode("ascii")
    for f in doc["revoked"]:
        if not isinstance(f, str) or not FPR.match(f):
            raise GateError("trusted_keys.json: malformed revoked fingerprint")
        revoked.add(f)
    return {"keys": keys, "revoked": revoked}


def resolve_trust(root, public_keys, pinned, revoked_extra, trust_file=None):
    """-> (candidates {fpr: pem}, revoked set, trust_source). Out-of-band keys replace the repository's; pinned fingerprints filter whatever is used."""
    repo = None
    if public_keys:
        cands = {}
        for p in public_keys:
            pem = read_limited(Path(p), LIMITS[TRUST_FILE])
            cands[pub_fingerprint(pem)] = pem
        source = "out-of-band public key"
        revoked = set()
        try:
            repo = load_trust(root, trust_file)
            revoked = set(repo["revoked"])
        except GateError:
            pass
    else:
        repo = load_trust(root, trust_file)
        cands, revoked, source = dict(repo["keys"]), set(repo["revoked"]), "repository trust file (NOT independent of the repository)"
    revoked |= set(revoked_extra or [])
    if pinned:
        for f in pinned:
            if not FPR.match(f):
                raise GateError("a pinned fingerprint must look like sha256:<64 hex>")
        cands = {f: p for f, p in cands.items() if f in set(pinned)}
        source += " + pinned fingerprint"
        if not cands:
            raise GateError("none of the available public keys matches a pinned fingerprint")
    return cands, revoked, source


# ----------------------------------------------------------------------------------------------------------------------------- manifest
def release_id(manifest: dict) -> str:
    return sha256_bytes(canonical({"content_digest": manifest["source"]["content_digest"], "artifacts": manifest["artifacts"], "gate": manifest["gate"]}))


def validate_manifest_shape(m) -> list:
    p = []
    if not isinstance(m, dict) or set(m) != {"schema", "type", "created_at", "source", "gate", "registry", "artifacts", "release_id", "signer", "informational_tools"}:
        return ["manifest: unexpected or missing top-level fields"]
    if m["schema"] != SCHEMA or m["type"] != TYPE:
        p.append("manifest: unsupported schema or type")
    s = m["source"]
    if not isinstance(s, dict) or set(s) != {"commit", "tree", "content_digest", "content_digest_spec"} \
            or not all(isinstance(s.get(k), str) for k in s) or not re.match(r"^[0-9a-f]{40}$", s.get("commit", "")) \
            or not re.match(r"^[0-9a-f]{40}$", s.get("tree", "")) or not SHA.match(s.get("content_digest", "")) or s.get("content_digest_spec") != CONTENT_SPEC:
        p.append("manifest: malformed source")
    g = m["gate"]
    if not isinstance(g, dict) or set(g) != {"command", "result", "allow_unverified", "unverified_accepted", "unsupported_declared"} or g.get("command") != "release-check" \
            or g.get("result") != "pass" or not isinstance(g.get("allow_unverified"), bool) \
            or not all(isinstance(g.get(k), list) and all(isinstance(x, str) for x in g[k]) for k in ("unverified_accepted", "unsupported_declared")):
        p.append("manifest: malformed gate")
    r = m["registry"]
    if not isinstance(r, dict) or set(r) != {"contract_version", "statuses"} or not isinstance(r.get("contract_version"), (str, int)) \
            or not isinstance(r.get("statuses"), dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in r["statuses"].items()):
        p.append("manifest: malformed registry identity")
    a = m["artifacts"]
    if not isinstance(a, dict) or set(a) != set(ARTIFACTS) or not all(isinstance(v, str) and SHA.match(v) for v in a.values()):
        p.append("manifest: malformed artifact hashes")
    if not isinstance(m["release_id"], str) or not SHA.match(m["release_id"]):
        p.append("manifest: malformed release_id")
    sg = m["signer"]
    if not isinstance(sg, dict) or set(sg) != {"fingerprint", "identity"} or not FPR.match(str(sg.get("fingerprint"))) or not isinstance(sg.get("identity"), str) \
            or not 0 < len(sg["identity"]) <= 128:
        p.append("manifest: malformed signer")
    if not isinstance(m["created_at"], str) or not re.match(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$", m["created_at"]):
        p.append("manifest: malformed created_at")
    if not isinstance(m["informational_tools"], dict):
        p.append("manifest: malformed informational_tools")
    return p


# ----------------------------------------------------------------------------------------------------------------------------- verification
def verify_attestation(root, *, public_keys=None, pinned=None, revoked=None, allow_unverified=False, trust_file=None) -> tuple:
    """-> (problems, info). Pure with respect to the repository: reads files and git objects, writes nothing. Every failure is a problem; no check is skippable."""
    root = Path(root).resolve()
    problems, info = [], {}
    adir = root / ATT_DIR
    try:
        mbytes = read_limited(adir / MANIFEST, LIMITS[MANIFEST])
        sig_text = read_limited(adir / SIGFILE, LIMITS[SIGFILE])
        receipt_bytes = read_limited(adir / RECEIPT, LIMITS[RECEIPT])
    except GateError as e:
        return [f"attestation incomplete: {e}"], info
    try:
        sig = base64.b64decode(sig_text.strip(), validate=True)
        if not 0 < len(sig) <= 256 or sig_text != base64.b64encode(sig) + b"\n":
            raise ValueError
    except ValueError:
        return ["manifest.json.sig is not a canonical base64 signature"], info
    try:
        manifest = json.loads(mbytes)
    except ValueError:
        return ["manifest.json is not valid JSON"], info
    shape = validate_manifest_shape(manifest)
    if shape:
        return shape, info
    if canonical(manifest) != mbytes:
        return ["manifest.json is not in the canonical form that is signed (bytes differ from its canonical serialisation)"], info
    # --- the signature, by a trusted and unrevoked key
    try:
        cands, revoked_set, source = resolve_trust(root, public_keys, pinned, revoked, trust_file)
    except GateError as e:
        return [f"trust: {e}"], info
    info["trust_source"] = source
    fpr = manifest["signer"]["fingerprint"]
    if fpr in revoked_set:
        problems.append(f"signer {fpr} is revoked")
    if fpr not in cands:
        problems.append(f"signer {fpr} is not a trusted key ({source})")
    elif not verify_signature(cands[fpr], mbytes, sig):
        problems.append("the signature does not verify (manifest altered, wrong key, or signature from another purpose)")
    if problems:
        return problems, info
    info["signer"] = fpr
    info["release_id"] = manifest["release_id"]
    # --- the manifest is internally consistent
    if release_id(manifest) != manifest["release_id"]:
        problems.append("release_id does not match the signed content digest, artifacts and gate result")
    # --- the artifacts on disk are the attested ones (not older, not edited)
    for name in ARTIFACTS:
        path = adir / RECEIPT if name == RECEIPT else root / "capabilities" / name
        try:
            actual = sha256_bytes(read_limited(path, 4 * LIMITS[RECEIPT]))
        except GateError as e:
            problems.append(f"artifact {name}: {e}")
            continue
        if actual != manifest["artifacts"][name]:
            problems.append(f"artifact {name} differs from the attested hash (older or modified)")
    try:
        receipt = json.loads(receipt_bytes)
        reg = json.loads((root / "capabilities" / "registry.json").read_bytes())
    except (ValueError, OSError):
        problems.append("receipt.json or registry.json cannot be parsed")
        return problems, info
    if not isinstance(receipt, dict) or receipt.get("result") != "pass" or receipt.get("command") != "release-check" or receipt.get("schema") != 1:
        problems.append("receipt.json is not a passing release-check receipt")
    else:
        for k, want in (("registry_sha256", sha256_bytes((root / "capabilities" / "registry.json").read_bytes())),
                        ("evidence_sha256", manifest["artifacts"]["evidence.json"]), ("tool_probe_sha256", manifest["artifacts"]["tool_probe.json"])):
            if receipt.get(k) != want:
                problems.append(f"receipt.{k} does not match the attested artifact")
        if receipt.get("statuses") != manifest["registry"]["statuses"]:
            problems.append("receipt statuses differ from the attested statuses")
        if receipt.get("unverified_accepted") != manifest["gate"]["unverified_accepted"] or receipt.get("unsupported_declared") != manifest["gate"]["unsupported_declared"]:
            problems.append("receipt acceptance lists differ from the attested gate result")
    if not isinstance(reg, dict) or reg.get("contract_version") != manifest["registry"]["contract_version"] \
            or {c: v.get("status") for c, v in (reg.get("capabilities") or {}).items()} != manifest["registry"]["statuses"]:
        problems.append("registry.json identity or statuses differ from the attested ones")
    # --- the policy of the attested release is the policy being asked for
    if manifest["gate"]["unverified_accepted"] and not allow_unverified:
        problems.append("the release was attested with accepted `unverified` capabilities: " + ", ".join(manifest["gate"]["unverified_accepted"])
                        + "; verify with --allow-unverified to accept that explicitly")
    if manifest["gate"]["allow_unverified"] != bool(manifest["gate"]["unverified_accepted"]):
        problems.append("gate.allow_unverified is inconsistent with the accepted list")
    # --- the tree being released is the attested tree
    try:
        if git(root, "rev-parse", "--is-shallow-repository").strip() == b"true":
            problems.append("the repository is shallow: attestation ancestry cannot be proven (fetch the full history)")
        st = head_state(root)
        d = dirty_paths(root, ignore_attestation=False)
        if d:
            problems.append("the working tree is not clean (the attestation and everything released must be committed): " + ", ".join(d[:8]))
        info["head"] = st
        src = manifest["source"]
        if run(["git", "-C", str(root), "cat-file", "-e", src["commit"] + "^{commit}"]).returncode != 0:
            problems.append("the attested commit is not in this repository's history")
        else:
            if git(root, "rev-parse", src["commit"] + "^{tree}").decode().strip() != src["tree"]:
                problems.append("the attested commit does not have the attested tree")
            if content_digest(root, src["commit"]) != src["content_digest"]:
                problems.append("the content digest of the attested commit differs from the signed one")
            if run(["git", "-C", str(root), "merge-base", "--is-ancestor", src["commit"], st["commit"]]).returncode != 0:
                problems.append("the attested commit is not an ancestor of (or equal to) HEAD: the attestation belongs to another line of history")
        head_digest = content_digest(root, st["commit"])
        if head_digest != src["content_digest"]:
            problems.append("HEAD's content (everything except release/attestation/) differs from what was attested: the attestation is for a different release")
    except GateError as e:
        problems.append(f"git binding could not be checked: {e}")
    return problems, info


# ----------------------------------------------------------------------------------------------------------------------------- live gate
def load_registry_module(root):
    spec = importlib.util.spec_from_file_location("argus_capreg_gate_cli", Path(root) / "scripts" / "capability_registry.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def live_release_check(root, allow_unverified=False, observe=None) -> tuple:
    """Runs the real `release-check` in-process (it probes the installed tools). -> (rc, receipt dict | None, raw receipt bytes | None, output)."""
    tmp = _tmpdir()
    try:
        reg = load_registry_module(root)
        argv = ["release-check", "--root", str(root), "--receipt", str(tmp / "receipt.json")] + (["--allow-unverified"] if allow_unverified else [])
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = reg.main(argv, observe=observe)
        receipt = json.loads((tmp / "receipt.json").read_text()) if rc == 0 and (tmp / "receipt.json").exists() else None
        raw = (tmp / "receipt.json").read_bytes() if receipt is not None else None
        return rc, receipt, raw, out.getvalue() + err.getvalue()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def informational_tools() -> dict:
    out = {}
    for name, cmd in (("perl", ["perl", "-e", "print $^V"]), ("unshare", ["unshare", "--version"])):
        try:
            r = subprocess.run(cmd, capture_output=True, timeout=10)
            out[name] = (r.stdout + r.stderr).decode("utf-8", "replace").strip().splitlines()[0][:80] if r.returncode == 0 and (r.stdout or r.stderr) else None
        except (OSError, subprocess.SubprocessError):
            out[name] = None
    out["note"] = "recorded (and signed) for information only: never compared by the gate and NOT covered by the tool-drift check"
    return out


def cmd_keygen(a) -> int:
    root = Path(a.root).resolve()
    for p in (a.private, a.public):
        if inside(Path(p), root):
            print("FAIL: key files must be created outside the repository", file=sys.stderr)
            return 2
        if Path(p).exists():
            print(f"FAIL: {p} already exists; refusing to overwrite a key", file=sys.stderr)
            return 2
    old = os.umask(0o077)
    try:
        r = run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", a.private])
        if r.returncode != 0:
            print("FAIL: openssl could not generate the key", file=sys.stderr)
            return 1
        os.chmod(a.private, 0o600)
        r = run(["openssl", "pkey", "-in", a.private, "-pubout", "-out", a.public])
        if r.returncode != 0:
            print("FAIL: openssl could not derive the public key", file=sys.stderr)
            return 1
    finally:
        os.umask(old)
    fpr = pub_fingerprint(Path(a.public).read_bytes())
    print(f"public key written to {a.public}; fingerprint {fpr}")
    print("The private key was written with mode 0600 and was not printed. Add the PUBLIC key to release/trust/trusted_keys.json (see docs).")
    return 0


def cmd_trust_update(a) -> int:
    """Adds one public key to, and/or revokes fingerprints in, release/trust/trusted_keys.json. Edits the file only; commit it yourself."""
    root = Path(a.root).resolve()
    path = root / TRUST_FILE
    cur = json.loads(read_limited(path, LIMITS[TRUST_FILE]))
    load_trust(root)                                    # the current file must itself be valid before it is edited
    revoke = list(dict.fromkeys(a.revoked_fingerprint))
    for f in revoke:
        if not FPR.match(f):
            print("FAIL: a revoked fingerprint must look like sha256:<64 hex>", file=sys.stderr)
            return 2
    new_fpr = None
    if a.public:
        pem = read_limited(Path(a.public), LIMITS[TRUST_FILE])
        if b"PRIVATE" in pem:
            print("FAIL: that file contains private key material; pass the PUBLIC key (and keep the private one out of the repository)", file=sys.stderr)
            return 2
        new_fpr = pub_fingerprint(pem)                  # raises GateError unless it is an Ed25519 public key
        if not a.id or not re.match(r"^[A-Za-z0-9._-]{1,64}$", a.id):
            print("FAIL: --id (letters, digits, . _ -; at most 64) is required with --public", file=sys.stderr)
            return 2
        if new_fpr in set(cur["revoked"]) | set(revoke):
            print(f"FAIL: {new_fpr} is revoked; a revoked key can never be trusted again", file=sys.stderr)
            return 1
        if any(k["fingerprint"] == new_fpr or k["id"] == a.id for k in cur["keys"]):
            print("FAIL: that key or id is already in the trust file", file=sys.stderr)
            return 1
        cur["keys"].append({"id": a.id, "fingerprint": new_fpr, "public_key_pem": pem.decode("ascii")})
    if not a.public and not revoke:
        print("FAIL: trust-update needs --public and/or --revoked-fingerprint", file=sys.stderr)
        return 2
    cur["revoked"] = sorted(set(cur["revoked"]) | set(revoke))
    if not [k for k in cur["keys"] if k["fingerprint"] not in set(cur["revoked"])]:
        print("FAIL: this would leave no trusted, unrevoked key; add the new key in the same call", file=sys.stderr)
        return 1
    cur["keys"].sort(key=lambda k: k["id"])
    path.write_text(json.dumps(cur, indent=1, sort_keys=True) + "\n")
    load_trust(root)                                    # what was written must load
    print(f"{TRUST_FILE} updated" + (f"; added {new_fpr}" if new_fpr else "") + (f"; revoked {', '.join(revoke)}" if revoke else "")
          + ". Commit it, then attest. Record the fingerprint OUTSIDE the repository: that copy is the trust anchor.")
    return 0


def inside(path: Path, root: Path) -> bool:
    try:
        Path(os.path.realpath(path)).relative_to(root)
        return True
    except ValueError:
        return False


def attest(root, key, identity, allow_unverified=False, observe=None, trust_file=None, now=None) -> tuple:
    """-> (rc, message). Writes release/attestation/* only after the live gate passed on a clean, committed tree and the key is a trusted one."""
    root = Path(root).resolve()
    key = Path(key)
    if inside(key, root):
        return 2, "FAIL: the private key must live outside the repository"
    try:
        d = dirty_paths(root, ignore_attestation=True)
        if d:
            return 1, "FAIL: the working tree must be clean (commit first; only release/attestation/ may differ): " + ", ".join(d[:8])
        if git(root, "rev-parse", "--is-shallow-repository").strip() == b"true":
            return 1, "FAIL: the repository is shallow; attest from a full clone"
        pub = run(["openssl", "pkey", "-in", str(key), "-pubout"])
        if pub.returncode != 0:
            return 1, "FAIL: the private key cannot be read (wrong format, or encrypted: the passphrase is asked on a terminal)"
        fpr = pub_fingerprint(pub.stdout)
        cands, revoked, _src = resolve_trust(root, None, None, None, trust_file)
        if fpr in revoked or fpr not in cands:
            return 1, f"FAIL: {fpr} is not a trusted, unrevoked key in {TRUST_FILE}; add its public key first (the attestation would not verify)"
        rc, receipt, raw, out = live_release_check(root, allow_unverified, observe)
        if rc != 0 or receipt is None:
            return 1, "FAIL: the release-check did not pass, nothing was attested:\n" + out.strip()
        reg_bytes = (root / "capabilities" / "registry.json").read_bytes()
        reg = json.loads(reg_bytes)
        st = head_state(root)
        manifest = {
            "schema": SCHEMA, "type": TYPE, "created_at": now or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "source": {"commit": st["commit"], "tree": st["tree"], "content_digest": content_digest(root, st["commit"]), "content_digest_spec": CONTENT_SPEC},
            "gate": {"command": "release-check", "result": "pass", "allow_unverified": bool(receipt["unverified_accepted"]),
                     "unverified_accepted": receipt["unverified_accepted"], "unsupported_declared": receipt["unsupported_declared"]},
            "registry": {"contract_version": reg.get("contract_version"), "statuses": {c: v["status"] for c, v in reg["capabilities"].items()}},
            "artifacts": {"evidence.json": sha256_bytes((root / "capabilities" / "evidence.json").read_bytes()),
                          "tool_probe.json": sha256_bytes((root / "capabilities" / "tool_probe.json").read_bytes()),
                          "registry.json": sha256_bytes(reg_bytes), RECEIPT: sha256_bytes(raw)},
            "release_id": "", "signer": {"fingerprint": fpr, "identity": identity}, "informational_tools": informational_tools(),
        }
        manifest["release_id"] = release_id(manifest)
        problems = validate_manifest_shape(manifest)
        if problems:
            return 1, "FAIL: internal error building the manifest: " + "; ".join(problems)
        mbytes = canonical(manifest)
        sig = sign_payload(key, mbytes)
        if not verify_signature(cands[fpr], mbytes, sig):
            return 1, "FAIL: the fresh signature does not verify with the trusted public key"
        adir = root / ATT_DIR
        adir.mkdir(parents=True, exist_ok=True)
        for f in adir.iterdir():
            if f.is_file() or f.is_symlink():
                f.unlink()
        (adir / MANIFEST).write_bytes(mbytes)
        (adir / SIGFILE).write_bytes(base64.b64encode(sig) + b"\n")
        (adir / RECEIPT).write_bytes(raw)
        return 0, (f"attested release {manifest['release_id']} for commit {st['commit']} (tree {st['tree']}), signer {fpr}; files in {ATT_DIR}/. "
                   "Commit them; then run `release_gate.py verify`.")
    except GateError as e:
        return 1, f"FAIL: {e}"


def gate(root, *, public_keys=None, pinned=None, revoked=None, allow_unverified=False, observe=None, trust_file=None, live=True) -> tuple:
    """-> (rc, lines). The release gate (live=True) or the attestation check alone (live=False)."""
    problems, info = verify_attestation(root, public_keys=public_keys, pinned=pinned, revoked=revoked, allow_unverified=allow_unverified, trust_file=trust_file)
    lines = []
    if not problems and live:
        rc, receipt, raw, out = live_release_check(root, allow_unverified, observe)
        if rc != 0 or receipt is None:
            problems.append("the live release-check failed:\n" + "\n".join("    " + ln for ln in out.strip().splitlines()))
        else:
            try:
                signed = json.loads((Path(root) / ATT_DIR / RECEIPT).read_bytes())
            except (ValueError, OSError):
                signed = None
            if signed != receipt:
                problems.append("the live release-check receipt differs from the signed receipt (the artifacts or the environment changed since attestation)")
    if problems:
        return 1, ["FAIL: release gate refused:"] + ["  " + p for p in problems]
    lines.append(f"attestation ok: release {info['release_id']}, signer {info['signer']}, trust: {info['trust_source']}")
    lines.append("live release-check ok and its receipt equals the signed one" if live else "(attestation check only: NOT the release gate; no live tool probe was made)")
    if live:
        lines.append("RELEASE GATE PASSED")
    return 0, lines


def main(argv=None, observe=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("command", choices=("keygen", "attest", "verify", "check-attestation", "trust-update"))
    ap.add_argument("--root", default=str(Path(__file__).resolve().parents[1]))
    ap.add_argument("--key", help="attest: path of the private key (outside the repository)")
    ap.add_argument("--identity", default="argus-release")
    ap.add_argument("--private", help="keygen: where to write the private key")
    ap.add_argument("--public", help="keygen: where to write the public key")
    ap.add_argument("--id", default=None, help="trust-update: id of the key being added")
    ap.add_argument("--allow-unverified", action="store_true")
    ap.add_argument("--public-key", action="append", default=[], help="verify: trusted public key (PEM) supplied out of band; replaces the repository's keys")
    ap.add_argument("--trusted-fingerprint", action="append", default=[], help="verify: pin the accepted signer (sha256:<hex>); can be repeated")
    ap.add_argument("--revoked-fingerprint", action="append", default=[])
    ap.add_argument("--trust-file", default=None, help=argparse.SUPPRESS)
    a = ap.parse_args(argv)
    root = Path(a.root).resolve()
    try:
        if a.command == "keygen":
            if not a.private or not a.public:
                print("FAIL: keygen needs --private and --public", file=sys.stderr)
                return 2
            return cmd_keygen(a)
        if a.command == "trust-update":
            return cmd_trust_update(a)
        if a.command == "attest":
            if not a.key:
                print("FAIL: attest needs --key", file=sys.stderr)
                return 2
            rc, msg = attest(root, a.key, a.identity, a.allow_unverified, observe, a.trust_file)
            print(msg, file=sys.stdout if rc == 0 else sys.stderr)
            return rc
        rc, lines = gate(root, public_keys=a.public_key, pinned=a.trusted_fingerprint, revoked=a.revoked_fingerprint, allow_unverified=a.allow_unverified,
                         observe=observe, trust_file=a.trust_file, live=a.command == "verify")
        print("\n".join(lines), file=sys.stdout if rc == 0 else sys.stderr)
        return rc
    except GateError as e:
        print(f"FAIL: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
