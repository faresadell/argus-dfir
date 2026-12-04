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
import test_engine_malware as _tm  # noqa: E402
import test_engine_partition as _tp  # noqa: E402
from argus_core.engine import sandboxed as SB  # noqa: E402
from argus_core.engine.report import verify_report  # noqa: E402

HAVE_EXT = shutil.which("mke2fs") is not None and shutil.which("debugfs") is not None
T = sf.EXT_FAKE_TIME


class Deleted(_ti.Investigate):
    @unittest.skipUnless(_tp.HAVE_TSK and HAVE_EXT, "needs real TSK (mmls/fls) and mke2fs/debugfs: NOT run")
    def test_deleted_files_listed_with_metadata_and_no_content_recovery(self):
        payload, note = b"MZ" + os.urandom(400), b"n" * 200
        files = {"docs/keep.txt": (b"kept\n" * 30, T - 5000), "tools/payload.exe": (payload, T - 4000), "tools/notes.txt": (note, T - 3000)}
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
        self.assertTrue(any("metadata from fls" in w for w in fls["warnings"]))
        rec = {i["data"]["path"]: i["data"] for i in fls["items"] if i["kind"] == "observation" and i["data"].get("artifact") == "deleted_file_content"}      # partitioned disk: fls/icat run at the partition offset
        self.assertEqual(set(rec), {"tools/payload.exe", "tools/notes.txt"})
        self.assertEqual(rec["tools/notes.txt"]["sha256"], hashlib.sha256(note).hexdigest())                                  # ground truth: the bytes the test wrote
        self.assertEqual(rec["tools/payload.exe"]["sha256"], hashlib.sha256(payload).hexdigest())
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
        # fls/icat ran on a private 0400 copy, Landlock-confined where the kernel allows it, and the record says exactly that
        iso = next(i for i in ex["items"] if i["kind"] == "observation" and "isolation" in i["data"])["data"]["isolation"]
        self.assertIs(iso["input_copy_unchanged"], True)
        self.assertIn("0400 copy", iso["private_dirs"])
        self.assertEqual(iso["filesystem"]["confined"], SB.landlock_abi() > 0)

    @unittest.skipUnless(_tp.HAVE_TSK and HAVE_EXT, "needs real TSK (fls/icat) and mke2fs/debugfs: NOT run")
    def test_deleted_pe_browser_download_and_executable_evidence_are_correlated(self):
        import sqlite3
        pe = _tm.build_pe(["CreateFileA", "ExitProcess"])
        with tempfile.TemporaryDirectory() as d:
            img = sf.make_ext_image(Path(d) / "p.img", {"docs/keep.txt": (b"kept\n" * 30, T - 5000), "tools/payload.exe": (pe, T - 4000)}, delete=("tools/payload.exe",)).read_bytes()
            db = Path(d) / "History"
            c = sqlite3.connect(db)
            c.executescript("create table urls(id integer primary key,url text,title text);create table visits(id integer primary key,url int,visit_time int);"
                            "create table downloads(id integer primary key,target_path text,tab_url text,start_time int,total_bytes int,danger_type int);"
                            "insert into urls values(1,'https://dl.example.test/p','P');")
            w = lambda s: int((s + 11644473600) * 1e6)    # noqa: E731
            c.execute("insert into visits values(1,1,?)", (w(1764324000),))
            c.execute("insert into downloads values(1,'C:\\\\Users\\\\u\\\\Downloads\\\\payload.exe','https://dl.example.test/p',?,10,0)", (w(1764324030),))
            c.commit()
            c.close()
            hist = db.read_bytes()
        self.start()
        ids = [self.upload(img, "bare.img"), self.upload(pe, "sample.bin"), self.upload(hist, "History")]
        out, done, ts = self.run_investigation(*ids)
        self.assertEqual(done["status"], "completed")
        rep = self.call("GET", f"/v1/engine/requests/{out['id']}/report", "alice").json()
        self.assertTrue(verify_report(rep))
        self.assertEqual({i: ts[f"e{i}.classify"]["result"]["result"]["output"]["evidence_type"] for i in range(3)}, {0: "filesystem_image", 1: "executable", 2: "sqlite_db"})
        rules = {c["rule"] for c in rep["correlations"]}
        self.assertEqual(rules, {"deleted_file_matches_executable", "download_then_deleted_name"})
        self.assertEqual(next(c for c in rep["correlations"] if c["rule"] == "deleted_file_matches_executable")["confidence"], 0.95)
        self.assertIn("deleted_executable_content", {f["rule"] for f in rep["findings"]})

    def _inv(self, *ev, preserve=False):
        r = self.call("POST", f"/v1/cases/{self.case}/engine/investigations", "alice", json={"evidence_ids": list(ev), "preserve_recovered_files": preserve})
        self.assertEqual(r.status_code, 202, r.text)
        done = self.runner().run_request(r.json()["id"])
        return r.json(), done, self.tasks_of(r.json()["id"])

    def _evidence(self):
        return {e["id"]: e for e in self.call("GET", f"/v1/cases/{self.case}/evidence", "alice").json()}

    @unittest.skipUnless(_tp.HAVE_TSK and HAVE_EXT, "needs real TSK (mmls/fls/icat) and mke2fs/debugfs: NOT run")
    def test_opt_in_preservation_creates_derived_evidence_with_custody_and_provenance(self):
        payload, note = _tm.build_pe(["CreateFileA", "ExitProcess"]), b"n" * 200
        files = {"docs/keep.txt": (b"kept\n" * 30, T - 5000), "tools/payload.exe": (payload, T - 4000), "tools/notes.txt": (note, T - 3000)}
        with tempfile.TemporaryDirectory() as d:
            img = sf.make_ext_image(Path(d) / "p.img", files, delete=("tools/payload.exe", "tools/notes.txt")).read_bytes()
        disk = fx.disk(fx.mbr([fx.ent(0x80, 0x83, fx.P1, len(img) // 512)]), {fx.P1: img}) + os.urandom(48)
        self.start()
        ev = self.upload(disk, "preserve.img")
        before = self._evidence()
        self._inv(ev)                                                                                     # WITHOUT the opt-in nothing is ingested
        self.assertEqual(set(self._evidence()), set(before))
        out, done, ts = self._inv(ev, preserve=True)
        self.assertEqual(done["status"], "completed")
        new = {i: e for i, e in self._evidence().items() if i not in before}
        self.assertEqual(sorted(e["sha256"] for e in new.values()), sorted([hashlib.sha256(payload).hexdigest(), hashlib.sha256(note).hexdigest()]))   # ground truth bytes
        pe = next(e for e in new.values() if e["sha256"] == hashlib.sha256(payload).hexdigest())
        self.assertEqual(pe["original_filename"], "recovered-payload.exe")
        acq = pe["acquisition"]
        self.assertTrue(acq["derived"] and acq["derived_from"] == ev and acq["parent_sha256"] == hashlib.sha256(disk).hexdigest())
        self.assertEqual((acq["path"], acq["partition_offset_sectors"]), ("tools/payload.exe", fx.P1))
        self.assertEqual(self.call("GET", f"/v1/evidence/{ev}", "alice").json()["sha256"], hashlib.sha256(disk).hexdigest())      # the original is untouched
        cust = self.call("GET", f"/v1/evidence/{pe['id']}/custody", "alice").json()
        self.assertTrue(cust and all(c["actor"].startswith("engine:user:") for c in cust), cust)                                  # custody names the engine acting for the examiner
        self.assertTrue(self.call("GET", f"/v1/evidence/{pe['id']}/custody/verification", "alice").json()["ok"])
        fls = ts["e0.fls0"]["result"]["result"]
        rec = {i["data"]["path"]: i["data"] for i in fls["items"] if i["kind"] == "observation" and i["data"].get("artifact") == "deleted_file_content"}
        self.assertEqual(rec["tools/payload.exe"]["derived_evidence_id"], pe["id"])
        self.assertTrue(any("preserved as derived evidence" in w for w in fls["warnings"]))
        n_before = len(self._evidence())
        self._inv(ev, preserve=True)                                                                      # idempotent: the same content from the same parent is not ingested twice
        self.assertEqual(len(self._evidence()), n_before)
        out2, done2, ts2 = self._inv(pe["id"])                                                            # the preserved file is ordinary evidence: it can be investigated
        self.assertEqual(ts2["e0.classify"]["result"]["result"]["output"]["evidence_type"], "executable")


for _n in [n for n in dir(_ti.Investigate) if n.startswith("test_") and n not in Deleted.__dict__]:
    setattr(Deleted, _n, None)
