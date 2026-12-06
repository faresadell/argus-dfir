"""Email and network logs through API -> runner -> engine on SYNTHETIC fixtures (tests/fixtures/commsfix.py). FIXTURE-based: real engine, runner,
authorization, audit and signed report; synthetic bytes in each format's documented layout."""
import hashlib
import sys
import unittest
from pathlib import Path

sys.path[:0] = [str(Path(__file__).resolve().parent), str(Path(__file__).resolve().parents[1]), str(Path(__file__).resolve().parents[1] / "fixtures")]
import commsfix as F  # noqa: E402
import test_engine_documents as _td  # noqa: E402


def rules(rep):
    return sorted(f["rule"] for f in rep["findings"] if f["rule"])


class EmailAndNetworkLogs(_td.Documents):
    def test_phish_eml_and_mbox(self):
        ts, rep = self._go(F.phish(), F.mbox())
        self.assertEqual([ts[f"e{i}.classify"]["result"]["result"]["output"]["family"] for i in range(2)], ["email", "email"])
        self.assertEqual([ts[f"e{i}.email"]["state"] for i in range(2)], ["completed"] * 2)
        self.assertEqual(ts["e0.netlog"]["state"], "cancelled")                       # condition not met: not shown as a failure
        want = ["email_auth_failure", "email_display_name_spoof", "email_link_text_mismatch", "email_reply_to_mismatch", "email_risky_attachment",
                "email_risky_attachment"]
        self.assertEqual(rules(rep), sorted(want * 2))
        exe = [f for f in rep["findings"] if f["rule"] == "email_risky_attachment" and f["severity"] == "high"]
        self.assertEqual(len(exe), 2)
        self.assertTrue(all(hashlib.sha256(F.EXE).hexdigest() in f["detail"] and "invoice.pdf.exe" in f["title"] for f in exe))
        mb = next(f for f in rep["findings"] if f["rule"] == "email_auth_failure" and f["basis"][0]["locator"] == "message 2")
        self.assertEqual(mb["severity"], "high")                                       # DMARC failed
        tl = [e for e in rep["timeline"] if e["kind"] == "email.received"]
        self.assertEqual(len(tl), 4)                                                   # 1 + 3 messages, each with a zoned top Received header
        self.assertTrue(all(e["when_utc"] for e in tl))
        mr = rep["manager_review"]
        self.assertTrue(any("Export it from the mail store" in r["text"] for r in mr["recommendations"]))
        self.assertTrue(any("proxy and DNS logs" in r["text"] for r in mr["recommendations"]))
        self.assertTrue(all(f["explanation"]["catalogued"] for f in rep["findings"] if f["rule"]))

    def test_vpn_firewall_dns_proxy_ground_truth(self):
        ts, rep = self._go(F.vpn_asa(), F.firewall_netfilter(), F.zeek_dns())
        self.assertEqual([ts[f"e{i}.netlog"]["state"] for i in range(3)], ["completed"] * 3)
        self.assertEqual(rules(rep), ["netlog_dns_nxdomain_burst", "netlog_dns_tunnel_pattern", "netlog_inbound_admin_allowed", "netlog_port_scan",
                                      "netlog_vpn_multiple_sources", "netlog_vpn_password_spray", "netlog_vpn_success_after_failures"])
        f = {x["rule"]: x for x in rep["findings"] if x["rule"]}
        self.assertIn(F.ATTACKER, f["netlog_vpn_password_spray"]["title"])
        self.assertIn("then logged in: svc-backup; address(es) assigned: 10.9.0.44", f["netlog_vpn_success_after_failures"]["detail"])
        self.assertIn("carol", f["netlog_vpn_multiple_sources"]["title"])
        self.assertIn("Inbound RDP from the internet allowed to 10.0.0.9", f["netlog_inbound_admin_allowed"]["title"])
        self.assertIn("under exfil.test (12 distinct)", f["netlog_dns_tunnel_pattern"]["title"])
        self.assertIn("probed 25 ports on 10.0.0.5", f["netlog_port_scan"]["title"])
        self.assertIn("60 failed lookups for 60 names", f["netlog_dns_nxdomain_burst"]["title"])
        self.assertFalse([e for e in rep["timeline"] if e["kind"].startswith("net.")])  # ASA and BSD syslog carry no zone: nothing is placed
        self.assertTrue(any("VPN concentrator" in r["text"] for r in rep["manager_review"]["recommendations"]))

    def test_proxy_beacon_fortigate_and_timeline(self):
        ts, rep = self._go(F.squid_beacon(), F.fortigate_vpn())
        self.assertEqual(rules(rep), ["netlog_beaconing", "netlog_large_outbound", "netlog_proxy_ip_host", "netlog_vpn_brute_force"])
        b = next(x for x in rep["findings"] if x["rule"] == "netlog_beaconing")
        self.assertIn("10.0.0.5 to 203.0.113.50:443 every ~60.0 s (8)", b["title"])
        vt = [e for e in rep["timeline"] if e["kind"] == "net.vpn_auth"]
        self.assertTrue(all(e["when_utc"] for e in vt))
        self.assertEqual(len(vt), 10)                                                  # FortiGate tz="+0000": placed
        self.assertTrue(all(e["description"].startswith("VPN login failure for alice from 198.51.100.8") for e in vt))

    def test_cross_source_pivot(self):
        auth = "".join(f"Mar  5 12:00:0{i} h sshd[1]: Failed password for root from {F.ATTACKER} port 22 ssh2\n" for i in range(1, 7)).encode()
        ts, rep = self._go(F.vpn_asa(), auth)
        piv = {(p["kind"], p["value"]): p for p in rep["manager_review"]["pivots"]}
        self.assertIn(("ip", F.ATTACKER), piv)
        self.assertEqual(len(piv[("ip", F.ATTACKER)]["evidence_ids"]), 2)

    def test_benign_inputs_have_no_findings(self):
        ts, rep = self._go(F.benign_message(), F.benign_proxy())
        self.assertEqual([ts["e0.email"]["state"], ts["e1.netlog"]["state"]], ["completed", "completed"])
        self.assertEqual(rules(rep), [])

    def test_library_hunts(self):
        self._go(F.phish(), F.fortigate_vpn())
        al = self.case_owner()
        got = {}
        for lid in ("email_risky_attachment", "vpn_login_failures", "inbound_admin_service"):
            h = self.svc.create_hunt(al, self.case, "", "library", library_id=lid)
            got[lid] = self.svc.run_hunt(al, h["id"])
        self.assertEqual({k: v["status"] for k, v in got.items()},
                         {"email_risky_attachment": "matches", "vpn_login_failures": "matches", "inbound_admin_service": "no_data"})
        self.assertEqual(got["vpn_login_failures"]["match_count"], 10)
        s = self.svc.import_ioc_set(al, self.case, "feed", "csv", f"sha256,{hashlib.sha256(F.EXE).hexdigest()}\nemail,pay@evil.test\ndomain,login.evil.test\n")
        r = self.svc.run_hunt(al, self.svc.create_hunt(al, self.case, "IOC sweep", "ioc", ioc_set_id=s["id"])["id"])
        self.assertEqual((r["status"], r["result"]["iocs_matched"]), ("matches", 3))      # attachment hash, reply-to address and linked host

if __name__ == "__main__":
    unittest.main()
