"""Pure correlation rules over hand-built consolidated results (FIXTURE data: no tool and no evidence involved)."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "core"))
from argus_core.engine import correlate as C  # noqa: E402


def b(ev, sha="a" * 64, loc=None):
    return [{"evidence_id": ev, "sha256": sha, "locator": loc}]


def cons(**kw):
    return {"findings": [], "observations": [], "timeline": [], **kw}


class Rules(unittest.TestCase):
    def test_history_ip_and_capture_flow_share_an_address(self):
        f = {"item_id": "f1", "title": "history", "basis": b("E1"), "data": {"rule": "history_reverse_shell", "ips": ["198.51.100.7"], "first_ts": "2024-03-05T12:00:30Z", "last_ts": "2024-03-05T12:00:30Z"}}
        o = {"item_id": "o1", "basis": b("E2"), "data": {"proto": "tcp", "src": "10.0.0.5", "dst": "198.51.100.7", "packets": 3, "first_ts": 1709640031, "last_ts": 1709640040}}
        cs = C.correlate(cons(findings=[f], observations=[o]))
        self.assertEqual([c["rule"] for c in cs], ["shared_address_log_capture"])
        self.assertEqual(cs[0]["confidence"], 0.8)

    def test_a_flow_from_the_same_evidence_is_not_a_cross_evidence_hit(self):
        f = {"item_id": "f1", "title": "t", "basis": b("E1"), "data": {"rule": "cron_suspicious_command", "ips": ["198.51.100.7"]}}
        o = {"item_id": "o1", "basis": b("E1"), "data": {"proto": "tcp", "src": "10.0.0.5", "dst": "198.51.100.7", "packets": 3, "first_ts": 1709640031, "last_ts": 1709640040}}
        self.assertEqual(C.correlate(cons(findings=[f], observations=[o])), [])

    def test_dns_and_browser_host(self):
        q = {"item_id": "q", "basis": b("PCAP"), "data": {"qname": "Dl.Example.Test."}}
        v = {"item_id": "v", "basis": b("HIST"), "data": {"host": "dl.example.test", "visits": 4}}
        self.assertEqual([c["rule"] for c in C.correlate(cons(observations=[q, v]))], ["dns_query_matches_browser_visit"])
        self.assertEqual(C.correlate(cons(observations=[q, {**v, "basis": b("PCAP")}])), [])             # same evidence: no cross-evidence claim
        self.assertEqual(C.correlate(cons(observations=[q, {**v, "data": {"host": "other.test", "visits": 1}}])), [])

    def test_deleted_hash_needs_identical_sha256_and_different_evidence(self):
        h = "c" * 64
        x = {"item_id": "x", "basis": b("EXE"), "data": {"hashes": {"sha256": h}}}
        d = {"item_id": "d", "basis": b("IMG"), "data": {"artifact": "deleted_file_content", "sha256": h, "path": "t/p.exe", "inode": 12, "bytes": 5}}
        self.assertEqual([c["rule"] for c in C.correlate(cons(observations=[x, d]))], ["deleted_file_matches_executable"])
        self.assertEqual(C.correlate(cons(observations=[x, {**d, "data": {**d["data"], "sha256": "d" * 64}}])), [])
        self.assertEqual(C.correlate(cons(observations=[x, {**d, "basis": b("EXE")}])), [])

    def test_download_name_match_is_weak_and_case_insensitive(self):
        dl = {"event_id": "e1", "kind": "browser.download", "normalized_utc": "2025-11-28T10:00:30Z", "basis": b("HIST"), "data": {"file": "Payload.EXE", "source_host": "h"}}
        d = {"item_id": "d", "basis": b("IMG"), "data": {"artifact": "deleted_entry", "path": "/tools/payload.exe"}}
        cs = C.correlate(cons(timeline=[dl], observations=[d]))
        self.assertEqual([(c["rule"], c["confidence"]) for c in cs], [("download_then_deleted_name", 0.55)])
        self.assertIn("weak evidence", cs[0]["not_established"])

    def test_output_is_deterministic(self):
        x = {"item_id": "x", "basis": b("EXE"), "data": {"hashes": {"sha256": "c" * 64}}}
        d = {"item_id": "d", "basis": b("IMG"), "data": {"artifact": "deleted_file_content", "sha256": "c" * 64, "path": "p", "inode": 1, "bytes": 1}}
        self.assertEqual(C.correlate(cons(observations=[x, d])), C.correlate(cons(observations=[d, x])))


if __name__ == "__main__":
    unittest.main()
