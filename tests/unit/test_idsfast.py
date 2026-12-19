"""Snort / Suricata fast alert logs in the network-log parser. Logs here are SYNTHETIC, written to the documented one-line alert layout. A
real-sample check runs when ARGUS_IDS_SAMPLES names a folder holding plaso's test_data snort3_alert_fast.log and suricata_alert_fast.log
(downloaded in CI with pinned sha256s, never committed); they are compared with the counts and values plaso's own fast-log parser test asserts."""
import hashlib
import ipaddress
import os
import sys
import time
import unittest
from pathlib import Path

sys.path[:0] = [str(Path(__file__).resolve().parents[2] / "packages" / "core")]
from argus_core.engine.classify import classify_head  # noqa: E402
from argus_core.engine.parsers import netlogs as N  # noqa: E402


def alert(ts, sid, msg, src, dst, proto="TCP", cls="Attempted Administrator Privilege Gain", pri=1):
    c = f" [Classification: {cls}]" if cls else ""
    p = f" [Priority: {pri}]" if pri else ""
    return f"{ts} [**] [{sid}] {msg} [**]{c}{p} {{{proto}}} {src} -> {dst}"


class Parse(unittest.TestCase):
    def test_suricata_and_snort_layouts(self):
        txt = "\n".join([alert("03/01/2024-10:15:00.123456", "1:2024897:3", "ET EXPLOIT Possible Log4j RCE", "203.0.113.9:51234", "10.0.0.5:8080"),
                         alert("24/03/01-10:16:00.5", "1:1000001:1", '"LOCAL test rule"', "10.0.0.5:5000", "198.51.100.7:443", cls="", pri=2),
                         alert("03/01-10:17:00.000001", "1:366:11", "PROTOCOL-ICMP PING", "fe80:0:0:0:0:0:0:1", "fe80:0:0:0:0:0:0:2", proto="ICMP", cls="", pri=0),
                         "not an alert line"]) + "\n"
        self.assertEqual(classify_head(txt.encode(), len(txt))["signature"], "netlog_ids_fast")
        p = N.parse(txt.encode())
        a, b, c = p["events"]
        self.assertEqual((a["source"], a["category"], a["time"], a["time_zone"], a["src_ip"], a["src_port"], a["dst_ip"], a["dst_port"], a["proto"],
                          a["signature_id"], a["signature"], a["classification"], a["priority"], a["action"]),
                         ("ids_fast", "ids", "2024-03-01T10:15:00.123456", "none", "203.0.113.9", 51234, "10.0.0.5", 8080, "tcp", "1:2024897:3",
                          "ET EXPLOIT Possible Log4j RCE", "Attempted Administrator Privilege Gain", 1, "alert"))
        self.assertEqual((b["time"], b["signature"], b["classification"], b["priority"]), ("2024-03-01T10:16:00.5", "LOCAL test rule", "", 2))
        self.assertEqual((c["time"], c["time_text"], c["src_ip"], c["src_port"], c.get("priority")), (None, "03/01-10:17:00.000001", "fe80::1", None, None))
        self.assertEqual(p["unrecognised_lines"], 1)

    def test_eve_strict_shape_time_and_payload_minimisation(self):
        import json
        event = dict(timestamp="2026-03-04T12:30:45.500000+0200", event_type="alert", proto="TCP",
                     src_ip="2001:db8::4", dest_ip="2001:db8::5", payload="PRIVATE", dest_port=443,
                     alert=dict(gid="1", signature_id="123", rev="2", severity="1", signature="Test"))
        data = json.dumps(event).encode()
        self.assertEqual(N.detect(data)[1], "netlog_suricata_eve")
        row = N.parse(data)["events"][0]
        self.assertEqual((row["signature_id"], row["time_zone"], row["dst_port"]), ("1:123:2", "offset", 443))
        self.assertNotIn("PRIVATE", str(row))
        for invalid in (dict(timestamp="unknown"), dict(dest_port=65536), dict(alert=[]), dict(src_ip="bad"),
                        dict(alert={**event["alert"], "signature_id": True}), dict(event_type="flow")):
            bad = json.dumps({**event, **invalid}).encode()
            self.assertFalse(N.parse(bad)["events"])
            self.assertIsNone(N.detect(bad))

    def test_ipv6_with_port_and_compressed(self):
        self.assertEqual(N._ids_addr("2001:df1:c200:c:0:0:0:35:60884"), ("2001:df1:c200:c::35", 60884))
        self.assertEqual(N._ids_addr("2001:db8::1"), ("2001:db8::1", None))
        self.assertEqual(N._ids_addr("10.1.2.3:0"), ("10.1.2.3", 0))
        self.assertEqual(N._ids_addr("zz:zz"), ("", None))

    def test_one_line_is_not_enough_and_lookalikes(self):
        one = alert("03/01/2024-10:15:00", "1:1:1", "x", "1.2.3.4:1", "5.6.7.8:2") + "\n"
        self.assertNotEqual(classify_head(one.encode(), len(one))["signature"], "netlog_ids_fast")
        txt = "03/01/2024-10:15:00 [**] something else entirely\n" * 3
        self.assertIsNone(N.detect(txt.encode()))

    def test_long_and_hostile_lines_are_linear(self):
        bad = "03/01/2024-10:15:00 [**] [1:1:1] " + "[**] " * 20000 + "\n"
        t = time.time()
        p = N.parse((bad * 5).encode())
        self.assertLess(time.time() - t, 2.0)
        self.assertEqual(p["events"], [])


class Reference(unittest.TestCase):
    SHA256 = {"snort3_alert_fast.log": "a81dcebbdda8a15c9aa791080c7b0e006230f75192467314c4580cca7f009fc7",
              "suricata_alert_fast.log": "ea2e41db68fe292c87b8e4df060db7ec338a9cee74fa56898dfc01a368aaf16d"}

    def load(self, name):
        p = os.environ.get("ARGUS_IDS_SAMPLES")
        if not p:
            self.skipTest("ARGUS_IDS_SAMPLES not set")
        data = (Path(p) / name).read_bytes()
        self.assertEqual(hashlib.sha256(data).hexdigest(), self.SHA256[name])
        self.assertEqual(classify_head(data[:4096], len(data))["signature"], "netlog_ids_fast")
        x = N.parse(data)
        self.assertEqual(x["unrecognised_lines"], 0)
        return x["events"]

    def test_snort3(self):
        e = self.load("snort3_alert_fast.log")
        self.assertEqual(len(e), 4)                                             # plaso: number_of_event_data == 4
        a = e[0]                                                                # plaso: event 0 (no year in the line: plaso writes year 0000)
        self.assertEqual((a["time"], a["time_text"], a["signature"], a["priority"], a["proto"], a["signature_id"], a["classification"]),
                         (None, "12/28-12:55:38.765402", "PROTOCOL-ICMP PING Unix", 3, "icmp", "1:366:11", ""))
        self.assertEqual(ipaddress.ip_address(a["src_ip"]), ipaddress.ip_address("2001:df1:c200:c:0:0:0:35"))
        self.assertEqual(ipaddress.ip_address(a["dst_ip"]), ipaddress.ip_address("2001:4860:4860:0:0:0:0:8888"))

    def test_suricata(self):
        e = self.load("suricata_alert_fast.log")
        self.assertEqual(len(e), 5)                                             # plaso: 5
        a = e[0]                                                                # plaso: event 0
        self.assertEqual((a["time"], a["signature"], a["classification"], a["priority"], a["proto"], a["signature_id"], a["src_ip"], a["src_port"],
                          a["dst_ip"], a["dst_port"]),
                         ("2010-05-10T10:08:59.667372", "ET WEB_CLIENT ACTIVEX iDefense COMRaider ActiveX Control Arbitrary File Deletion",
                          "Web Application Attack", 3, "tcp", "1:2009187:4", "11.11.232.144", 80, "192.168.1.4", 56068))


if __name__ == "__main__":
    unittest.main()
