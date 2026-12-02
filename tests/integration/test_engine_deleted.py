"""Deleted-file METADATA from the REAL Sleuth Kit `fls` through the whole engine. The disk is a GENUINE ext4 image (mke2fs + debugfs) inside a hand-assembled MBR; ground truth = which
files the test deleted with debugfs. Skipped (not faked) when TSK or the ext tools are missing. Content recovery is NOT implemented and is asserted to be absent."""
import hashlib
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path[:0] = [str(Path(__file__).resolve().parent), str(Path(__file__).resolve().parents[1])]
import support_files as sf  # noqa: E402
import support_mmls_fixtures as fx  # noqa: E402
import test_engine_investigate as _ti  # noqa: E402
import test_engine_partition as _tp  # noqa: E402
from argus_core.engine.report import verify_report  # noqa: E402

HAVE_EXT = shutil.which("mke2fs") is not None and shutil.which("debugfs") is not None
T = sf.EXT_FAKE_TIME


class Deleted(_ti.Investigate):
    @unittest.skipUnless(_tp.HAVE_TSK and HAVE_EXT, "needs real TSK (mmls/fls) and mke2fs/debugfs: NOT run")
    def test_deleted_files_listed_with_metadata_and_no_content_recovery(self):
        files = {"docs/keep.txt": (b"kept\n" * 30, T - 5000), "tools/payload.exe": (b"MZ" + os.urandom(400), T - 4000), "tools/notes.txt": (b"n" * 200, T - 3000)}
        with tempfile.TemporaryDirectory() as d:
            img = sf.make_ext_image(Path(d) / "p.img", files, delete=("tools/payload.exe", "tools/notes.txt")).read_bytes()
        n = len(img) // 512
        disk = fx.disk(fx.mbr([fx.ent(0x80, 0x83, fx.P1, n)]), {fx.P1: img}) + os.urandom(32)
        self.start()
        ev = self.upload(disk, "deleted.img")
        out, done, ts = self.run_investigation(ev)
        self.assertEqual(done["status"], "completed")
        rep = self.call("GET", f"/v1/engine/requests/{out['id']}/report", "alice").json()
        self.assertTrue(verify_report(rep))
        self.assertIn("deleted_entries_present", {f["rule"] for f in rep["findings"]})
        fls = ts["e0.fls0"]["result"]["result"]
        fnd = [i for i in fls["items"] if i["kind"] == "finding" and i["data"].get("rule") == "deleted_entries_present"]
        self.assertEqual(len(fnd), 1)
        self.assertEqual((fnd[0]["data"]["count"], fnd[0]["data"]["suspicious_extension_count"]), (2, 1))              # ground truth: 2 deleted files, one is .exe
        obs = {i["data"]["path"]: i["data"] for i in fls["items"] if i["kind"] == "observation" and i["data"].get("artifact") == "deleted_entry"}
        self.assertEqual(set(obs), {"/tools/payload.exe", "/tools/notes.txt"})
        self.assertEqual((obs["/tools/payload.exe"]["size"], obs["/tools/notes.txt"]["size"]), (402, 200))
        self.assertNotIn("/docs/keep.txt", obs)                                                                           # the kept file is not reported as deleted
        self.assertTrue(any(e["kind"] == "fs.deleted_inode_change" for e in fls["timeline"]))
        self.assertTrue(any("content recovery is NOT implemented" in w for w in fls["warnings"]))
        self.assertTrue(all(f["basis"] for f in fls["items"] if f["kind"] == "finding"))

    @unittest.skipUnless(_tp.HAVE_TSK and HAVE_EXT, "needs real TSK (fls/icat) and mke2fs/debugfs: NOT run")
    def test_bare_filesystem_deleted_content_is_hashed_and_typed_not_stored(self):
        payload = b"MZ" + os.urandom(900)
        note = b"meeting notes " * 40
        files = {"docs/keep.txt": (b"kept\n" * 30, T - 5000), "tools/payload.jpg": (payload, T - 4000), "tools/notes.txt": (note, T - 3000)}
        with tempfile.TemporaryDirectory() as d:
            img = sf.make_ext_image(Path(d) / "p.img", files, delete=("tools/payload.jpg", "tools/notes.txt")).read_bytes()
        self.start()
        ev = self.upload(img, "bare.img")
        out, done, ts = self.run_investigation(ev)
        self.assertEqual(done["status"], "completed")
        rep = self.call("GET", f"/v1/engine/requests/{out['id']}/report", "alice").json()
        self.assertTrue(verify_report(rep))
        ex = ts["e0.extfs"]["result"]["result"]
        got = {i["data"]["path"]: i["data"] for i in ex["items"] if i["kind"] == "observation" and i["data"].get("artifact") == "deleted_file_content"}
        self.assertEqual(set(got), {"tools/payload.jpg", "tools/notes.txt"})
        self.assertEqual(got["tools/notes.txt"]["sha256"], hashlib.sha256(note).hexdigest())            # ground truth: the bytes the test wrote
        self.assertEqual(got["tools/payload.jpg"]["sha256"], hashlib.sha256(payload).hexdigest())
        self.assertEqual(got["tools/payload.jpg"]["evidence_type"], "unknown")                               # a bare 'MZ' is not a valid PE: reported honestly, not guessed
        self.assertTrue(any("NOT preserved" in w for w in ex["warnings"]))


for _n in [n for n in dir(_ti.Investigate) if n.startswith("test_") and n not in Deleted.__dict__]:
    setattr(Deleted, _n, None)
