"""SYNTHETIC email and network-log fixtures in each format's documented layout. Addresses are from the documentation ranges (RFC 5737) and private
ranges; domains end in .test. No real mail, traffic or customer data. Each builder returns bytes and documents its ground truth."""
from __future__ import annotations

import base64
import io
import zipfile

ATTACKER = "198.51.100.8"        # VPN spray / success-after-failures source
SCANNER = "198.51.100.7"         # port scanner, inbound RDP
EXE = b"MZ" + b"\0" * 58 + (64).to_bytes(4, "little") + b"PE\0\0" + b"\0" * 400 + b"synthetic, not a program"


def _b64(b: bytes) -> str:
    return base64.encodebytes(b).decode()


def _docm() -> bytes:
    z = io.BytesIO()
    with zipfile.ZipFile(z, "w") as zz:
        zz.writestr("[Content_Types].xml", "<Types/>")
        zz.writestr("word/vbaProject.bin", b"synthetic")
    return z.getvalue()


def phish() -> bytes:
    """Ground truth: email_auth_failure (dmarc=fail -> high), email_display_name_spoof, email_reply_to_mismatch, email_link_text_mismatch,
    email_risky_attachment x2 (invoice.pdf.exe: executable + double extension -> high; report.docm: macro -> medium)."""
    return f"""Received: from mail.evil.test (mail.evil.test [198.51.100.20]) by mx.contoso.test with ESMTPS id 1; Thu, 5 Mar 2026 12:00:05 +0000
Received: from [10.66.0.2] (unknown [10.66.0.2]) by mail.evil.test; Thu, 5 Mar 2026 11:59:59 +0000
Authentication-Results: mx.contoso.test; spf=fail smtp.mailfrom=contoso-mail.test; dkim=none; dmarc=fail header.from=contoso-mail.test
From: "ceo@contoso.test" <ceo@contoso-mail.test>
Reply-To: pay@evil.test
To: judy@contoso.test, finance@contoso.test
Subject: =?utf-8?q?Urgent=3A_overdue_invoice?=
Date: Thu, 5 Mar 2026 12:00:00 +0000
Message-ID: <phish-1@contoso-mail.test>
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="B1"

--B1
Content-Type: text/html; charset=utf-8

<p>Please pay today: <a href="https://login.evil.test/pay?session=SECRET123">https://www.contoso.test/payments</a></p>
--B1
Content-Type: application/pdf; name="invoice.pdf.exe"
Content-Disposition: attachment; filename="invoice.pdf.exe"
Content-Transfer-Encoding: base64

{_b64(EXE)}
--B1
Content-Type: application/vnd.ms-word.document.macroEnabled.12
Content-Disposition: attachment; filename="report.docm"
Content-Transfer-Encoding: base64

{_b64(_docm())}
--B1--
""".encode()


def benign_message(n: int = 1) -> bytes:
    return f"""Received: from mx.partner.test (mx.partner.test [192.0.2.10]) by mx.contoso.test; Fri, 6 Mar 2026 09:0{n}:00 +0100
Authentication-Results: mx.contoso.test; spf=pass smtp.mailfrom=partner.test; dkim=pass header.d=partner.test; dmarc=pass header.from=partner.test
From: Alice Partner <alice@partner.test>
To: judy@contoso.test
Subject: Minutes {n}
Date: Fri, 6 Mar 2026 09:0{n}:00 +0100
Message-ID: <ok-{n}@partner.test>
MIME-Version: 1.0
Content-Type: text/plain; charset=utf-8

See https://docs.partner.test/minutes/{n}?id=7 for the minutes.
""".encode()


def mbox() -> bytes:
    """Three messages: benign, phish, benign. The phish is message 2."""
    parts = [benign_message(1), phish(), benign_message(2)]
    return b"".join(b"From MAILER-DAEMON Thu Mar  5 12:00:00 2026\n" + p + b"\n" for p in parts)


def vpn_asa() -> bytes:
    """Ground truth (Cisco ASA, no zone): netlog_vpn_password_spray (6 accounts from ATTACKER), netlog_vpn_success_after_failures (svc-backup
    after 6 failures), netlog_vpn_multiple_sources (carol from 3 public addresses within 30 minutes)."""
    out = []
    for i, u in enumerate(("alice", "bob", "dave", "erin", "frank", "svc-backup")):
        out.append(f"Mar 05 2026 03:10:{i:02d}: %ASA-6-113005: AAA user authentication Rejected : reason = AAA failure : server = 10.1.1.1 : user = {u} : user IP = {ATTACKER}")
    out.append(f"Mar 05 2026 03:11:00: %ASA-4-722051: Group <RA> User <svc-backup> IP <{ATTACKER}> IPv4 Address <10.9.0.44> assigned to session")
    for i, ip in enumerate(("203.0.113.10", "203.0.113.20", "203.0.113.30")):
        out.append(f"Mar 05 2026 09:{i * 10:02d}:00: %ASA-6-113039: Group <RA> User <carol> IP <{ip}> AnyConnect parent session started.")
    out.append("Mar 05 2026 09:40:00: %ASA-6-302014: Teardown TCP connection 1 for outside:203.0.113.5/443 to inside:10.0.0.5/5555 duration 0:00:01")
    return ("\n".join(out) + "\n").encode()


def firewall_netfilter() -> bytes:
    """Ground truth (netfilter, BSD syslog: no year, no zone): netlog_port_scan (SCANNER -> 10.0.0.5, 25 ports denied),
    netlog_inbound_admin_allowed (RDP from SCANNER to 10.0.0.9 accepted)."""
    out = [f"Mar  5 12:00:{i:02d} fw kernel: [100.{i}] IPT-DROP: IN=eth0 OUT= MAC=00 SRC={SCANNER} DST=10.0.0.5 LEN=60 TOS=0x00 TTL=50 ID=1 PROTO=TCP "
           f"SPT=4{i:04d} DPT={1000 + i} WINDOW=1024 SYN" for i in range(25)]
    out.append(f"Mar  5 12:01:00 fw kernel: [200.0] IPT-ACCEPT: IN=eth0 OUT=eth1 SRC={SCANNER} DST=10.0.0.9 LEN=60 PROTO=TCP SPT=50000 DPT=3389 SYN")
    return ("\n".join(out) + "\n").encode()


def zeek_dns() -> bytes:
    """Ground truth (Zeek TSV, epoch UTC): netlog_dns_tunnel_pattern (12 long subdomains of exfil.test from 10.0.0.7),
    netlog_dns_nxdomain_burst (60 NXDOMAIN answers for 60 names from 10.0.0.8)."""
    hdr = ("#separator \\x09\n#set_separator\t,\n#empty_field\t(empty)\n#unset_field\t-\n#path\tdns\n#open\t2026-03-05-12-00-00\n"
           "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\ttrans_id\tquery\tqclass_name\tqtype_name\trcode_name\n"
           "#types\ttime\tstring\taddr\tport\taddr\tport\tenum\tcount\tstring\tstring\tstring\tstring\n")
    rows = []
    t = 1772712000.0
    for i in range(12):
        rows.append(f"{t + i:.6f}\tC{i}\t10.0.0.7\t5{i:04d}\t10.0.0.1\t53\tudp\t{i}\t{'a' * 10}{i:02d}{'b' * 20}.exfil.test\tC_INTERNET\tTXT\tNOERROR")
    for i in range(60):
        rows.append(f"{t + 100 + i:.6f}\tD{i}\t10.0.0.8\t6{i:04d}\t10.0.0.1\t53\tudp\t{i}\tq{i * 7919 % 100000:05d}xk.dga.test\tC_INTERNET\tA\tNXDOMAIN")
    rows.append(f"{t + 200:.6f}\tE1\t10.0.0.9\t40000\t10.0.0.1\t53\tudp\t1\twww.partner.test\tC_INTERNET\tA\tNOERROR")
    return (hdr + "\n".join(rows) + "\n#close\t2026-03-05-13-00-00\n").encode()


def squid_beacon() -> bytes:
    """Ground truth (Squid, epoch UTC): netlog_beaconing (10.0.0.5 -> 203.0.113.50 every 60 s, 8 requests) and netlog_proxy_ip_host
    (requests name a bare public IP)."""
    t = 1772712000.0
    rows = [f"{t + 60 * i:.3f}    120 10.0.0.5 TCP_MISS/200 512 GET http://203.0.113.50/gate.php?id=abc - HIER_DIRECT/203.0.113.50 text/html" for i in range(8)]
    rows.append(f"{t + 31:.3f}    80 10.0.0.6 TCP_MISS/200 9000 GET http://www.partner.test/index.html - HIER_DIRECT/192.0.2.10 text/html")
    rows.append(f"{t + 47:.3f}    80 10.0.0.6 TCP_MISS/200 900 GET http://www.partner.test/logo.png - HIER_DIRECT/192.0.2.10 image/png")
    return ("\n".join(rows) + "\n").encode()


def fortigate_vpn() -> bytes:
    """Ground truth (FortiGate with tz=, so placed on the timeline): netlog_vpn_brute_force (10 ssl-login-fail for alice from ATTACKER), and
    a large outbound transfer (netlog_large_outbound: 10.0.0.5 -> 203.0.113.99, 2 x 60 MiB)."""
    out = []
    for i in range(10):
        out.append(f'date=2026-03-05 time=04:00:{i:02d} devname="FGT1" devid="FG100F" logid="0101039426" type="event" subtype="vpn" level="alert" '
                   f'tz="+0000" action="ssl-login-fail" tunneltype="ssl-web" remip={ATTACKER} user="alice" reason="sslvpn_login_permission_denied" msg="SSL user failed to logged in"')
    for i in range(2):
        out.append(f'date=2026-03-05 time=05:0{i}:00 devname="FGT1" devid="FG100F" logid="0000000013" type="traffic" subtype="forward" level="notice" '
                   f'tz="+0000" srcip=10.0.0.5 srcport=5000{i} dstip=203.0.113.99 dstport=443 proto=6 action="close" sentbyte={60 * 1024 * 1024} rcvdbyte=4000')
    return ("\n".join(out) + "\n").encode()


def benign_proxy() -> bytes:
    t = 1772712000.0
    return ("\n".join(f"{t + 7 * i + (i * i) % 13:.3f}    80 10.0.0.6 TCP_MISS/200 900 GET http://www.partner.test/p{i}.html - HIER_DIRECT/192.0.2.10 text/html"
                      for i in range(20)) + "\n").encode()
