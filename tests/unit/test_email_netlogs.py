"""Email (.eml/mbox) and network logs (Zeek, BIND, Squid, netfilter, Cisco ASA, FortiGate, OpenVPN) on SYNTHETIC fixtures (tests/fixtures/commsfix.py):
classifier and parser FIXTURE tests, no real mail or traffic."""
import hashlib
import sys
import unittest
from pathlib import Path

sys.path[:0] = [str(Path(__file__).resolve().parents[1] / "fixtures"), str(Path(__file__).resolve().parents[2] / "packages" / "core")]
import commsfix as F  # noqa: E402
from argus_core.engine.classify import classify_head  # noqa: E402
from argus_core.engine.parsers import mailmsg as EM  # noqa: E402
from argus_core.engine.parsers import netlogs as NL  # noqa: E402


def cls(b):
    return classify_head(b[:2048], len(b))


class Classify(unittest.TestCase):
    def test_messages_and_logs_are_recognised_by_content(self):
        exp = {F.phish: ("email_message", "rfc5322_headers"), F.mbox: ("email_mbox", "mbox_from_line"), F.vpn_asa: ("network_log", "netlog_cisco_asa"),
               F.firewall_netfilter: ("network_log", "netlog_netfilter"), F.zeek_dns: ("network_log", "netlog_zeek_dns"),
               F.squid_beacon: ("network_log", "netlog_squid"), F.fortigate_vpn: ("network_log", "netlog_fortigate")}
        for fn, want in exp.items():
            c = cls(fn())
            self.assertEqual((c["evidence_type"], c["signature"]), want, fn.__name__)

    def test_lookalikes_are_not_claimed(self):
        for b in (b"Name: x\nValue: y\nOther: z\n", b"From: a@b.test\n\nonly one header\n", b"Subject: hi\nDate: today\nTo: x\n",
                  b"1709640001 is a number\nand so is 2\n", b"date=today time=now\nnothing else\n", b"From someone at the bar\nhello\n"):
            self.assertNotIn(cls(b)["evidence_type"], ("email_message", "email_mbox", "network_log"), b)

    def test_existing_types_are_unaffected(self):
        auth = b"Mar  5 12:00:01 h sshd[1]: Failed password for root from 1.2.3.4 port 1 ssh2\nMar  5 12:00:02 h sshd[1]: Failed password for root from 1.2.3.4 port 1 ssh2\n"
        self.assertEqual(cls(auth)["evidence_type"], "linux_auth_log")
        self.assertEqual(cls(b'{"Records": [{"eventVersion": "1.08", "eventSource": "iam.amazonaws.com"}]}')["evidence_type"], "cloud_audit_log")
        self.assertEqual(cls(b"root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1::/usr/sbin:/usr/sbin/nologin\nbin:x:2:2:bin:/bin:/usr/sbin/nologin\n")["evidence_type"], "linux_passwd")


class Email(unittest.TestCase):
    def test_phish_facts(self):
        m = EM.parse(F.phish(), "email_message")["messages"][0]
        self.assertEqual((m["from"], m["from_domain"], m["reply_to_domain"]), ("ceo@contoso-mail.test", "contoso-mail.test", "evil.test"))
        self.assertEqual(m["subject"], "Urgent: overdue invoice")                          # RFC 2047 decoded
        self.assertEqual(m["auth"], {"spf": "fail", "dkim": "none", "dmarc": "fail"})
        self.assertEqual(m["authserv_id"], "mx.contoso.test")
        self.assertEqual([h["ip"] for h in m["received"]], ["198.51.100.20", "10.66.0.2"])
        self.assertEqual(m["received"][0]["time"], "2026-03-05T12:00:05+00:00")
        self.assertEqual(m["display_name_domains"], ["contoso.test"])
        self.assertEqual(m["link_mismatches"], [{"shown": "contoso.test", "target_host": "login.evil.test", "target": "https://login.evil.test/pay"}])
        self.assertFalse(any("SECRET123" in u for u in m["urls"]))                       # query strings are never kept
        self.assertEqual(m["recipients"], 2)

    def test_attachments_are_hashed_and_identified_not_extracted(self):
        atts = {a["filename"]: a for a in EM.parse(F.phish(), "email_message")["messages"][0]["attachments"]}
        exe = atts["invoice.pdf.exe"]
        self.assertEqual(exe["sha256"], hashlib.sha256(F.EXE).hexdigest())
        self.assertEqual((exe["detected_type"], exe["severity"]), ("executable", "high"))
        self.assertTrue(any("double extension" in r for r in exe["risk_reasons"]))
        docm = atts["report.docm"]
        self.assertTrue(docm["zip"]["macro_project"])
        self.assertEqual(docm["severity"], "medium")

    def test_type_mismatch_and_encrypted_archive(self):
        import io
        import zipfile
        z = io.BytesIO()
        with zipfile.ZipFile(z, "w") as zz:
            zz.writestr("a.txt", "x")
        raw = bytearray(z.getvalue())
        raw[6] |= 1                                                     # local header flag: encrypted
        cd = raw.find(b"PK\x01\x02")
        raw[cd + 8] |= 1                                                # central directory flag: encrypted
        msg = (b"From: a@b.test\nTo: c@d.test\nMessage-ID: <1@b.test>\nSubject: s\nMIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=X\n\n"
               b"--X\nContent-Type: application/pdf\nContent-Disposition: attachment; filename=scan.pdf\nContent-Transfer-Encoding: base64\n\n"
               + F._b64(F.EXE).encode() + b"--X\nContent-Type: application/zip\nContent-Disposition: attachment; filename=files.zip\n"
               b"Content-Transfer-Encoding: base64\n\n" + F._b64(bytes(raw)).encode() + b"--X--\n")
        atts = {a["filename"]: a for a in EM.parse(msg, "email_message")["messages"][0]["attachments"]}
        self.assertEqual(atts["scan.pdf"]["type_mismatch"], "named '.pdf' but the content is executable")
        self.assertEqual(atts["files.zip"]["zip"]["encrypted_members"], 1)
        self.assertEqual(atts["files.zip"]["severity"], "medium")

    def test_mbox_split_numbers_and_benign(self):
        mail = EM.parse(F.mbox(), "email_mbox")
        self.assertEqual((mail["messages_total"], mail["unreadable"]), (3, 0))
        self.assertEqual([m["subject"] for m in mail["messages"]], ["Minutes 1", "Urgent: overdue invoice", "Minutes 2"])
        ok = mail["messages"][0]
        self.assertEqual((ok["auth"], ok["display_name_domains"], ok["link_mismatches"], ok["attachments"]),
                         ({"spf": "pass", "dkim": "pass", "dmarc": "pass"}, [], [], []))
        self.assertEqual(ok["received"][0]["time_zone"], "offset")

    def test_unknown_zone_is_not_invented(self):
        t, z = EM._date("Thu, 5 Mar 2026 12:00:00 -0000")
        self.assertEqual(z, "none")
        self.assertEqual(EM._date("not a date"), (None, "none"))

    def test_malformed_message_does_not_hide_others(self):
        mail = EM.parse(b"From x Thu Mar  5 12:00:00 2026\nFrom: =?bad?q?x\nSubject: \xff\xfe\n\n\x00\x01\nFrom y Thu Mar  5 12:00:01 2026\n" + F.benign_message(), "email_mbox")
        self.assertEqual(mail["messages_total"], 2)
        self.assertEqual(len(mail["messages"]) + mail["unreadable"], 2)
        self.assertEqual(mail["messages"][-1]["subject"], "Minutes 1")


class NetLogs(unittest.TestCase):
    def test_sources_counts_and_categories(self):
        exp = {F.vpn_asa: {"cisco_asa": 10}, F.firewall_netfilter: {"netfilter": 26}, F.zeek_dns: {"zeek_dns": 73}, F.squid_beacon: {"squid": 10},
               F.fortigate_vpn: {"fortigate": 12}}
        for fn, want in exp.items():
            log = NL.parse(fn())
            self.assertEqual(log["by_source"], want, fn.__name__)
            self.assertEqual(log["unrecognised_lines"], 0, fn.__name__)
        self.assertEqual(NL.parse(F.vpn_asa())["ignored_lines"], 1)            # a teardown message: supported layout, not used by any rule

    def test_times(self):
        z = NL.parse(F.zeek_dns())["events"][0]
        self.assertEqual((z["time"], z["time_zone"]), ("2026-03-05T12:00:00Z", "utc"))
        nf = NL.parse(F.firewall_netfilter())["events"][0]
        self.assertEqual((nf["time"], nf["time_zone"]), (None, "none"))       # BSD syslog: no year, no zone -> never placed
        self.assertIsNotNone(nf["t"])                                         # but still ordered within the log
        asa = NL.parse(F.vpn_asa())["events"][0]
        self.assertEqual((asa["time"], asa["time_zone"]), ("2026-03-05T03:10:00", "none"))
        fg = NL.parse(F.fortigate_vpn())["events"][0]
        self.assertEqual((fg["time"], fg["time_zone"]), ("2026-03-05T04:00:00+00:00", "utc"))

    def test_asa_vpn_and_direction(self):
        es = NL.parse(F.vpn_asa())["events"]
        self.assertEqual({e["outcome"] for e in es[:6]}, {"failure"})
        ok = es[6]
        self.assertEqual((ok["category"], ok["user"], ok["src_ip"], ok["assigned_ip"], ok["outcome"]), ("vpn", "svc-backup", F.ATTACKER, "10.9.0.44", "success"))
        built = NL.parse(b"Mar 05 2026 12:00:04: %ASA-6-302013: Built outbound TCP connection 1 for outside:203.0.113.5/443 (203.0.113.5/443) to inside:10.0.0.5/5555 (1.2.3.4/5555)\n")["events"][0]
        self.assertEqual((built["src_ip"], built["dst_ip"], built["dst_port"]), ("10.0.0.5", "203.0.113.5", 443))

    def test_other_layouts(self):
        b = NL.parse(b"05-Mar-2026 12:00:01.123 queries: info: client @0x7f00 10.0.0.5#53211 (a.evil.test): query: a.evil.test IN A +E(0)K (10.0.0.1)\n")["events"][0]
        self.assertEqual((b["source"], b["query"], b["qtype"], b["src_ip"]), ("bind_query", "a.evil.test", "A", "10.0.0.5"))
        o = NL.parse(b"2026-03-05 12:00:01 198.51.100.9:5555 TLS: Username/Password authentication succeeded for username 'carol'\n"
                     b"2026-03-05 12:00:02 198.51.100.9:5556 AUTH-PAM: BACKGROUND: user 'dave' failed to authenticate: Authentication failure\n")["events"]
        self.assertEqual([(e["user"], e["outcome"]) for e in o], [("carol", "success"), ("dave", "failure")])
        j = NL.parse(b'{"ts":1772712000.5,"uid":"C1","id.orig_h":"10.0.0.5","id.orig_p":1,"id.resp_h":"203.0.113.5","id.resp_p":443,"proto":"tcp",'
                     b'"conn_state":"REJ","orig_bytes":0}\n')["events"][0]
        self.assertEqual((j["source"], j["action"]), ("zeek_conn", "failed"))
        sq = NL.parse(F.squid_beacon())["events"][0]
        self.assertEqual((sq["host"], sq["url"]), ("203.0.113.50", "http://203.0.113.50/gate.php"))     # query string removed

    def test_unrecognised_lines_are_counted_not_guessed(self):
        log = NL.parse(F.squid_beacon() + b"this is not a log line\nneither is this\n")
        self.assertEqual((log["by_source"], log["unrecognised_lines"]), ({"squid": 10}, 2))


if __name__ == "__main__":
    unittest.main()
