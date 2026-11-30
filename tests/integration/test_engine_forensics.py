"""Ground-truth investigation of SYNTHETIC evidence (a PCAP and a Linux auth log built here from known values) through the real API, real runner and the
in-process parsers. REAL parsers/engine; the evidence itself is synthetic, not real-world."""
import socket
import struct
import sys
import unittest
from pathlib import Path

sys.path[:0] = [str(Path(__file__).resolve().parent), str(Path(__file__).resolve().parents[1])]
import test_engine_investigate as _ti  # noqa: E402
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
        for n in ("e0.pdf", "e0.pcap", "e1.pdf", "e1.authlog"):                # inapplicable branches never ran
            self.assertEqual(ts[n]["state"], "cancelled", n)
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
