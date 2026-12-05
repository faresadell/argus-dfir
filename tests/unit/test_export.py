"""export.py: signed case bundles. The verifier must reject every kind of tampering, an unexpected key, unsafe member names,
and missing local evidence copies; it never extracts or executes anything."""
import hashlib
import io
import json
import os
import stat
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "core"))
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

from argus_core import export as X  # noqa: E402
from argus_core.errors import ConfigError, ValidationError  # noqa: E402

EVIDENCE = b"evidence bytes held by the recipient"
FILES = {"case.json": b'{"name": "c"}\n', "evidence.json": json.dumps([{"id": "e1", "sha256": hashlib.sha256(EVIDENCE).hexdigest(),
                                                                         "original_filename": "a.bin"}]).encode(),
         "custody/e1.json": b"[]\n"}
META = {"case_id": "c1", "created_at": "2026-12-05T00:00:00Z", "created_by": "user:x", "omitted": []}


def rewrite(data: bytes, change) -> bytes:
    """Copy a bundle, letting `change(name, bytes)` return new bytes, None (drop) or a list of extra (name, bytes)."""
    src, out = zipfile.ZipFile(io.BytesIO(data)), io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        for i in src.infolist():
            new = change(i.filename, src.read(i.filename))
            if new is not None:
                z.writestr(i.filename, new)
        extra = change(None, None)
        for name, b in extra or []:
            z.writestr(name, b)
    return out.getvalue()


class Export(unittest.TestCase):
    def setUp(self):
        self.signer = X.ExportSigner(Ed25519PrivateKey.generate())
        self.data, self.msha = X.build(FILES, META, self.signer)

    def test_intact_bundle_verifies_and_is_deterministic(self):
        rep = X.verify(self.data, expected_fingerprint=self.signer.fingerprint)
        self.assertTrue(rep["ok"], rep)
        self.assertEqual((rep["files_checked"], rep["manifest_sha256"], rep["case_id"]), (3, self.msha, "c1"))
        self.assertEqual(X.build(FILES, META, self.signer)[0], self.data)

    def test_without_fingerprint_it_warns(self):
        rep = X.verify(self.data)
        self.assertTrue(rep["ok"])
        self.assertTrue(any("out of band" in n for n in rep["notes"]))

    def test_modified_file_is_detected(self):
        bad = rewrite(self.data, lambda n, b: (b + b" " if n == "case.json" else b) if n else None)
        rep = X.verify(bad)
        self.assertFalse(rep["ok"])
        self.assertIn("case.json does not match its manifest hash", rep["problems"])

    def test_added_and_removed_files_are_detected(self):
        self.assertIn("extra.txt is not listed in the manifest",
                      X.verify(rewrite(self.data, lambda n, b: b if n else [("extra.txt", b"x")]))["problems"])
        self.assertIn("custody/e1.json is listed but missing",
                      X.verify(rewrite(self.data, lambda n, b: (None if n == "custody/e1.json" else b) if n else None))["problems"])

    def test_edited_manifest_breaks_the_signature(self):
        bad = rewrite(self.data, lambda n, b: (b.replace(b'"c1"', b'"c2"') if n == "manifest.json" else b) if n else None)
        self.assertEqual(X.verify(bad)["problems"], ["the signature does not match manifest.json"])

    def test_resigned_by_another_key_fails_the_fingerprint_pin(self):
        other = X.ExportSigner(Ed25519PrivateKey.generate())
        forged, _ = X.build({**FILES, "case.json": b'{"name": "forged"}\n'}, META, other)
        self.assertTrue(X.verify(forged)["ok"], "self-consistent: only the pinned fingerprint can tell")
        rep = X.verify(forged, expected_fingerprint=self.signer.fingerprint)
        self.assertFalse(rep["ok"])
        self.assertIn("the signing key is NOT the expected one (fingerprint differs)", rep["problems"])

    def test_unsafe_names_rejected_on_build_and_verify(self):
        for name in ("../x", "/abs", "a\\b", "manifest.json", "a/../b"):
            with self.assertRaises(ValidationError):
                X.build({name: b"x"}, META, self.signer)
        bad = rewrite(self.data, lambda n, b: b if n else [("../escape", b"x")])
        self.assertFalse(X.verify(bad)["ok"])

    def test_not_a_zip(self):
        self.assertFalse(X.verify(b"not a zip")["ok"])

    def test_evidence_dir_check(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertFalse(X.verify(self.data, evidence_dir=d)["ok"])
            Path(d, "copy.bin").write_bytes(EVIDENCE)
            rep = X.verify(self.data, evidence_dir=d)
            self.assertTrue(rep["ok"], rep)
            self.assertEqual(rep["evidence_files_checked"], 1)

    def test_keygen_and_key_file_rules(self):
        with tempfile.TemporaryDirectory() as d:
            p = str(Path(d, "k.pem"))
            fp = X.keygen(p)
            self.assertEqual(stat.S_IMODE(os.stat(p).st_mode), 0o600)
            self.assertEqual(X.ExportSigner.from_file(p).fingerprint, fp)
            with self.assertRaises(FileExistsError):
                X.keygen(p)                                   # never overwrites a key
            os.chmod(p, 0o644)
            with self.assertRaises(ConfigError):
                X.ExportSigner.from_file(p)
            os.chmod(p, 0o600)
            link = Path(d, "link.pem")
            link.symlink_to(p)
            with self.assertRaises(ConfigError):
                X.ExportSigner.from_file(str(link))
        self.assertNotIn("PRIVATE", repr(self.signer))


if __name__ == "__main__":
    unittest.main()
