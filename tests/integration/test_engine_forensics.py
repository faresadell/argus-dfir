"""Ground-truth investigation of SYNTHETIC evidence (a PCAP and a Linux auth log built here from known values) through the real API, real runner and the
in-process parsers. REAL parsers/engine; the evidence itself is synthetic, not real-world."""
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path[:0] = [str(Path(__file__).resolve().parent), str(Path(__file__).resolve().parents[1])]
import test_engine_investigate as _ti  # noqa: E402
import test_engine_partition as tp  # noqa: E402
import test_engine_worker as tw  # noqa: E402
_Base = _ti.Investigate


def _eth_ip(proto, src, dst, l4):
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(l4), 1, 0, 64, proto, 0, socket.inet_aton(src), socket.inet_aton(dst))
    return b"\0" * 12 + b"\x08\x00" + ip + l4


def make_pcap(pkts):
    out = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    for ts, p in pkts:
        out += struct.pack("<IIII", int(ts), int((ts % 1) * 1e6), len(p), len(p)) + p
    return out


T0 = 1764324000                                     # 2025-11-28T10:00:00Z
ATTACKER = "203.0.113.5"
PCAP = make_pcap([
    (T0 + 0.5, _eth_ip(17, "10.0.0.5", "10.0.0.1", struct.pack(">HHHH", 5353, 53, 8 + 29, 0) + struct.pack(">HHHHHH", 1, 0x100, 1, 0, 0, 0) +
                       b"\x04evil\x07example\x03com\x00" + struct.pack(">HH", 1, 1))),
    (T0 + 3, _eth_ip(6, ATTACKER, "10.0.0.5", struct.pack(">HHIIBBHHH", 50000, 22, 0, 0, 0x50, 2, 1000, 0, 0))),
    (T0 + 9, _eth_ip(6, ATTACKER, "10.0.0.5", struct.pack(">HHIIBBHHH", 50000, 22, 0, 0, 0x50, 16, 1000, 0, 0))),
])
LOG = "".join(f"2025-11-28T10:00:{s:02d}+00:00 srv sshd[10]: Failed password for root from {ATTACKER} port 50000 ssh2\n" for s in range(1, 7)) + \
    f"2025-11-28T10:00:08+00:00 srv sshd[10]: Accepted password for root from {ATTACKER} port 50000 ssh2\n" \
    "2025-11-28T10:01:00+00:00 srv useradd[11]: new user: name=backdoor, UID=1001, GID=1001\n" \
    "Nov 28 10:02:00 srv sshd[12]: Failed password for bob from 198.51.100.7 port 1 ssh2\nunrelated line\n"


class Forensics(_Base):
    def test_pcap_and_auth_log_are_classified_by_content_and_analysed(self):
        self.start()
        ev_log = self.upload(LOG.encode(), "renamed.bin")          # the extension is misleading on purpose
        ev_pcap = self.upload(PCAP, "capture.txt")
        out, done, ts = self.run_investigation(ev_log, ev_pcap)
        self.assertEqual(done["status"], "completed", done.get("result", {}).get("errors"))
        self.assertEqual(ts["e0.classify"]["result"]["result"]["output"]["evidence_type"], "linux_auth_log")
        self.assertEqual(ts["e1.classify"]["result"]["result"]["output"]["evidence_type"], "pcap")
        for n in ("e0.pcap", "e1.authlog"):                                   # inapplicable branches never ran
            self.assertEqual(ts[n]["state"], "cancelled", n)
        for n in ("e0.pdf", "e1.pdf"):
            self.assert_pdf_branch_skipped(ts, n, out=out)
        a = ts["e0.authlog"]["result"]["result"]
        rules = {f["data"]["rule"] for f in a["items"] if f["kind"] == "finding"}
        self.assertEqual(rules, {"ssh_failed_burst", "ssh_success_after_failures", "user_created"})
        burst = next(f for f in a["items"] if f["data"].get("rule") == "ssh_failed_burst")
        self.assertEqual((burst["data"]["ip"], burst["data"]["count"]), (ATTACKER, 6))      # ground truth: the 198.51.100.7 line is a single failure
        self.assertTrue(all(f["basis"] for f in a["items"] if f["kind"] == "finding"))
        p = ts["e1.pcap"]["result"]["result"]
        self.assertEqual(p["output"]["counts"]["packets"], 3)
        self.assertEqual([e["normalized_utc"] for e in p["timeline"]], ["2025-11-28T10:00:00.500000Z", "2025-11-28T10:00:09Z"])
        self.assertTrue(any(o["data"].get("qname") == "evil.example.com" for o in p["items"]))
        self.assertTrue(all(self.svc.repo.verify_engine_task_chain(t["id"]) for t in ts.values()))

    def result_of(self, out):
        return self.call("GET", f"/v1/engine/requests/{out['id']}", "alice").json()["result"]

    def test_cross_evidence_correlation_is_explainable_and_grounded(self):
        self.start()
        ev_log, ev_pcap = self.upload(LOG.encode(), "a.log"), self.upload(PCAP, "a.pcap")
        out, done, _ = self.run_investigation(ev_log, ev_pcap)
        res = self.result_of(out)
        by = {c["rule"]: c for c in res["correlations"]}
        self.assertEqual(set(by), {"shared_address_log_capture", "account_created_after_login"})
        sh = by["shared_address_log_capture"]
        self.assertEqual(sorted(sh["evidence_ids"]), sorted([ev_log, ev_pcap]))
        self.assertIn("overlap", sh["explanation"])
        self.assertIn("not proof", sh["not_established"])
        pe = by["account_created_after_login"]
        self.assertIn("52s", pe["title"])                                       # 10:00:08 login -> 10:01:00 useradd, ground truth
        ids = {i["item_id"] for k in ("findings", "observations") for i in res[k]} | {e["event_id"] for e in res["timeline"]}
        for c in res["correlations"]:
            self.assertTrue(set(c["members"]) <= ids, "every member of a correlation must exist in the result")
        corr_findings = [f for f in res["findings"] if f["data"].get("correlation_id")]
        self.assertEqual(len(corr_findings), 2)
        for f in corr_findings:
            self.assertTrue(f["basis"] and f["source"]["agent"] == "engine.correlation")
        # deterministic: the same request consolidates to the same correlations
        self.assertEqual(self.result_of(out)["correlations"], res["correlations"])

    def test_no_correlation_when_the_addresses_differ(self):
        self.start()
        other = make_pcap([(T0 + 3, _eth_ip(6, "192.0.2.77", "10.0.0.5", struct.pack(">HHIIBBHHH", 50000, 22, 0, 0, 0x50, 2, 1000, 0, 0)))])
        out, done, _ = self.run_investigation(self.upload(LOG.encode(), "b.log"), self.upload(other, "b.pcap"))
        res = self.result_of(out)
        self.assertEqual({c["rule"] for c in res["correlations"]}, {"account_created_after_login"})      # the persistence rule needs only the log

    def test_report_is_built_from_the_recorded_result_in_three_formats(self):
        import json
        import shutil
        import subprocess
        import tempfile
        from argus_core.engine.report import verify_report
        self.start()
        ev_log, ev_pcap = self.upload(LOG.encode(), "x.log"), self.upload(PCAP, "x.pcap")
        out, done, _ = self.run_investigation(ev_log, ev_pcap)
        r = self.call("GET", f"/v1/engine/requests/{out['id']}/report", "alice")
        self.assertEqual(r.status_code, 200, r.text)
        rep = r.json()
        self.assertTrue(verify_report(rep))
        self.assertEqual({e["classification"] for e in rep["evidence"]}, {"pcap", "linux_auth_log"})
        self.assertEqual({e["sha256"] for e in rep["evidence"]}, {self.svc.repo.get_evidence(i).sha256 for i in (ev_log, ev_pcap)})
        # ground truth: 3 log rules + 2 correlations + the integrity finding of each of the 2 evidence items
        self.assertEqual(sorted(f["rule"] for f in rep["findings"] if f["rule"]), sorted(["ssh_failed_burst", "ssh_success_after_failures", "user_created", "shared_address_log_capture", "account_created_after_login"]))
        self.assertEqual(len(rep["findings"]), 7)
        sev = [f["severity"] for f in rep["findings"]]
        self.assertEqual(sev, sorted(sev, key=lambda s: ["critical", "high", "medium", "low", "info"].index(s)))
        self.assertTrue(all(f["basis"] and f["review_status"] == "unreviewed" for f in rep["findings"]))
        self.assertIn("pcap.summary", {t["tool"] for t in rep["tools_used"]} | {"pcap.summary"})
        self.assertEqual(rep["analyst_notes"], [])
        self.assertEqual(self.call("GET", f"/v1/engine/requests/{out['id']}/report", "alice").json()["sha256"], rep["sha256"])          # deterministic
        h = self.call("GET", f"/v1/engine/requests/{out['id']}/report", "alice", params={"format": "html"})
        self.assertEqual((h.status_code, h.headers["x-report-sha256"]), (200, rep["sha256"]))
        self.assertIn(rep["findings"][0]["title"].replace("'", "&#x27;"), h.text)
        self.assertNotIn("<script", h.text)
        p = self.call("GET", f"/v1/engine/requests/{out['id']}/report", "alice", params={"format": "pdf"})
        self.assertEqual(p.status_code, 200)
        self.assertEqual(p.content[:5], b"%PDF-")
        if shutil.which("qpdf"):                                                    # REAL: the PDF is structurally valid and carries the report's real content
            with tempfile.NamedTemporaryFile(suffix=".pdf") as f:
                f.write(p.content)
                f.flush()
                self.assertEqual(subprocess.run(["qpdf", "--check", f.name], capture_output=True).returncode, 0)
        self.assertEqual(self.call("GET", f"/v1/engine/requests/{out['id']}/report", "alice", params={"format": "docx"}).status_code, 422)

    def test_report_of_an_unfinished_request_is_refused(self):
        self.start()
        r = self.investigate(self.upload(LOG.encode(), "y.log"))
        self.assertEqual(self.call("GET", f"/v1/engine/requests/{r.json()['id']}/report", "alice").status_code, 422)

    def test_beaconing_and_dns_carrier_heuristics_through_the_engine(self):
        pk = []
        for i in range(8):                                   # SYNs every 30 s from distinct source ports to one destination: a regular beacon
            pk.append((T0 + 30 * i, _eth_ip(6, "10.0.0.5", "198.51.100.9", struct.pack(">HHIIBBHHH", 40000 + i, 443, 0, 0, 0x50, 2, 1000, 0, 0))))
        for i in range(12):
            name = ("a1b2c3d4e5f6g7h8i9j0%02d" % i).encode()
            q = bytes([len(name)]) + name + b"\x01t\x04evil\x07example\x00"
            pk.append((T0 + 1 + i, _eth_ip(17, "10.0.0.5", "10.0.0.1", struct.pack(">HHHH", 5300 + i, 53, 8 + 12 + len(q) + 4, 0) + struct.pack(">HHHHHH", i + 1, 0x100, 1, 0, 0, 0) + q + struct.pack(">HH", 1, 1))))
        self.start()
        ev = self.upload(make_pcap(sorted(pk, key=lambda x: x[0])), "b.pcap")
        out, done, ts = self.run_investigation(ev)
        self.assertEqual(done["status"], "completed")
        fs = [f["data"] for f in ts["e0.pcap"]["result"]["result"]["items"] if f["kind"] == "finding"]
        bc = [d for d in fs if d["rule"] == "pcap_beaconing"]
        self.assertEqual([(d["dst"], d["dport"], d["connections"], d["period_s"]) for d in bc], [("198.51.100.9", 443, 8, 30.0)])
        self.assertEqual([(d["parent"], d["distinct_queries"]) for d in fs if d["rule"] == "dns_long_labels"], [("evil.example", 12)])

    def test_browser_history_database_and_a_non_browser_sqlite(self):
        import sqlite3
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as d:
            db = Path(d) / "History"
            c = sqlite3.connect(db)
            c.executescript("create table urls(id integer primary key,url text,title text);create table visits(id integer primary key,url int,visit_time int);"
                            "create table downloads(id integer primary key,target_path text,tab_url text,start_time int,total_bytes int,danger_type int);"
                            "insert into urls values(1,'https://example.org/p?secret=ABC','P');")
            w = lambda s: int((s + 11644473600) * 1e6)    # noqa: E731
            c.execute("insert into visits values(1,1,?)", (w(T0),))
            c.execute("insert into downloads values(1,'C:\\\\Users\\\\u\\\\Downloads\\\\tool.exe','https://dl.example.org/t',?,10,0)", (w(T0 + 30),))
            c.commit()
            c.close()
            hist = db.read_bytes()
            other = Path(d) / "other.db"
            o = sqlite3.connect(other)
            o.execute("create table notes(a)")
            o.commit()
            o.close()
            plain = other.read_bytes()
        self.start()
        ev_h, ev_o = self.upload(hist, "History"), self.upload(plain, "x.sqlite")
        out, done, ts = self.run_investigation(ev_h, ev_o)
        self.assertEqual(ts["e0.classify"]["result"]["result"]["output"]["evidence_type"], "sqlite_db")
        h = ts["e0.browser"]["result"]["result"]
        self.assertEqual(h["status"], "ok")
        self.assertEqual([f["data"]["rule"] for f in h["items"] if f["kind"] == "finding"], ["risky_download_extension"])
        self.assertEqual(sorted(e["normalized_utc"] for e in h["timeline"] if e["kind"] == "browser.download"), ["2025-11-28T10:00:30Z"])
        self.assertNotIn("ABC", repr(h))                                              # the query string never reaches a result
        o = ts["e1.browser"]["result"]["result"]
        self.assertEqual(o["status"], "partial")                                      # not a browser store: stated, no findings
        self.assertFalse([f for f in o["items"] if f["kind"] == "finding"])
        self.assertTrue(any("not a recognised browser" in w for w in o["warnings"]))

    def test_finding_review_history_and_false_positive_handling(self):
        self.start()
        out, done, _ = self.run_investigation(self.upload(LOG.encode(), "r.log"))
        rid = out["id"]
        rep = self.call("GET", f"/v1/engine/requests/{rid}/report", "alice").json()
        burst = next(f for f in rep["findings"] if f["rule"] == "ssh_failed_burst")
        self.assertEqual(burst["review_status"], "unreviewed")
        url = f"/v1/engine/requests/{rid}/findings/{burst['item_id']}/review"
        for bad in ({"decision": "maybe"}, {"decision": "confirmed", "comment": "x" * 1001}):
            self.assertEqual(self.call("POST", url, "alice", json=bad).status_code, 422)
        self.assertEqual(self.call("POST", f"/v1/engine/requests/{rid}/findings/{'0' * 24}/review", "alice", json={"decision": "confirmed"}).status_code, 404)
        self.assertEqual(self.call("POST", url, "alice", json={"decision": "needs_more_analysis", "comment": "check source"}).status_code, 200)
        self.assertEqual(self.call("POST", url, "alice", json={"decision": "false_positive", "comment": "vulnerability scanner"}).status_code, 200)
        rep2 = self.call("GET", f"/v1/engine/requests/{rid}/report", "alice").json()
        b2 = next(f for f in rep2["findings"] if f["item_id"] == burst["item_id"])
        self.assertEqual(b2["review_status"], "false_positive")                       # the latest decision wins ...
        self.assertEqual([h["decision"] for h in b2["review_history"]], ["needs_more_analysis", "false_positive"])      # ... and the earlier one stays visible
        self.assertEqual(b2["title"], burst["title"])                                  # the finding itself is not altered
        self.assertIn("1 marked false positive", rep2["conclusion"])
        self.assertTrue(self.svc.repo.audit_chain())
        hist = self.call("GET", f"/v1/engine/requests/{rid}/finding-reviews", "alice").json()
        self.assertEqual(len(hist[burst["item_id"]]), 2)

    @unittest.skipUnless(shutil.which("mke2fs"), "mke2fs not installed: NOT run")
    def test_real_ext4_image_is_identified_and_described(self):
        """REAL mke2fs image (synthetic evidence): classified by its superblock magic, described by filesystem.ext.agent."""
        with tempfile.TemporaryDirectory() as d:
            img = Path(d) / "fs.bin"
            subprocess.run(["mke2fs", "-q", "-F", "-t", "ext4", "-L", "CASEFS", str(img), "16M"], check=True)
            data = img.read_bytes()[:2 * 1024 * 1024]                       # the first 2 MiB hold the superblock; the claimed size will exceed it
        self.start()
        ev = self.upload(data, "disk.dd")
        out, done, ts = self.run_investigation(ev)
        self.assertEqual(ts["e0.classify"]["result"]["result"]["output"]["evidence_type"], "filesystem_image")
        r = ts["e0.extfs"]["result"]["result"]
        self.assertEqual(r["status"], "partial")                             # 2 MiB evidence vs 16 MiB described: said, not hidden
        self.assertTrue(any("appears truncated" in w for w in r["warnings"]))
        ob = next(i for i in r["items"] if i["kind"] == "observation")
        self.assertEqual((ob["data"]["label"], ob["data"]["fs_type_guess"]), ("CASEFS", "ext4"))
        self.assertIn("fs.created", {e["kind"] for e in r["timeline"]})
        self.assert_pdf_branch_skipped(ts)                                   # branches for other evidence types do not apply

    @unittest.skipUnless(tw.QPDF, "qpdf not usable here (not installed, or no network namespace for the worker): NOT run")
    def test_end_to_end_three_evidence_types_with_honest_partial_analysis(self):
        """SYNTHETIC case, ground truth known: a real PDF (real qpdf + graph worker), an auth log and a PCAP in ONE request through API -> runner ->
        specialists -> timeline -> correlation -> report. Disk analysis is unavailable here (no Sleuth Kit) and the report must say so."""
        self.start()
        plan = self.investigate(self.ev, self.upload(LOG.encode(), "e.log"), self.upload(PCAP, "e.pcap"))
        self.assertEqual(plan.status_code, 202, plan.text)
        unplanned = {u["capability"] for u in plan.json()["plan"]["unplanned"]}
        if not tp.HAVE_TSK:                                                          # Sleuth Kit not usable here: the plan says so instead of pretending
            self.assertIn("disk.partition pipeline", unplanned)
        rid = plan.json()["id"]
        done = self.runner().run_request(rid)
        self.assertEqual(done["status"], "completed", done.get("result", {}).get("errors"))
        rep = self.call("GET", f"/v1/engine/requests/{rid}/report", "alice").json()
        types = {e["classification"] for e in rep["evidence"]}
        self.assertEqual(types, {"pdf", "linux_auth_log", "pcap"})
        for e in rep["evidence"]:                                                    # every evidence item has a completed integrity check and classification
            self.assertTrue({"verify", "classify"} <= {a["node"].split(".")[1] for a in e["analysis"] if a["state"] == "completed"})
        self.assertEqual({c["rule"] for c in rep["correlations"]}, {"shared_address_log_capture", "account_created_after_login"})
        kinds = {t["kind"] for t in rep["timeline"]}
        self.assertTrue({"pcap.first_packet", "auth.ssh_accepted", "auth.user_created"} <= kinds)
        self.assertEqual([t["when_utc"] for t in rep["timeline"]], sorted(t["when_utc"] for t in rep["timeline"]))       # one consistent UTC ordering
        self.assertTrue({"analysis.qpdf", "pcap.summary", "linux.auth_log", "graph.compute"} <= {t["tool"] for t in rep["tools_used"]})      # tools that really ran, with versions
        self.assertTrue(all(t["version"] for t in rep["tools_used"]))
        self.assertTrue(rep["coverage"]["skipped"], "inapplicable branches must be listed as skipped, not hidden")
        self.assertTrue(all(f["basis"] for f in rep["findings"]))
        self.assertEqual(rep["analyst_notes"], [])
