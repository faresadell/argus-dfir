"""Linux text artifacts through API -> runner -> engine on SYNTHETIC fixtures (tests/fixtures/linuxfix.py). FIXTURE-based: real engine/runner/authorization/audit/report, synthetic bytes."""
import sys
import unittest
from pathlib import Path

sys.path[:0] = [str(Path(__file__).resolve().parent), str(Path(__file__).resolve().parents[1]), str(Path(__file__).resolve().parents[1] / "fixtures")]
import linuxfix as F  # noqa: E402
import test_engine_documents as _td  # noqa: E402
from argus_core.engine.report import verify_report  # noqa: E402


class Linux(_td.Documents):
    def test_passwd_crontab_and_history_in_one_request(self):
        ts, rep = self._go(F.PASSWD, F.CRON, F.HIST)
        self.assertEqual({i: ts[f"e{i}.classify"]["result"]["result"]["output"]["evidence_type"] for i in range(3)},
                         {0: "linux_passwd", 1: "linux_crontab", 2: "linux_shell_history"})
        self.assertEqual([ts[f"e{i}.authlog"]["state"] for i in range(3)], ["completed"] * 3)
        rules = sorted(f["rule"] for f in rep["findings"] if f["rule"])
        self.assertEqual(rules, ["cron_suspicious_command", "cron_suspicious_command", "history_anti_forensics", "history_download_and_execute", "history_privilege_or_account_change",
                                 "history_reverse_shell", "passwd_extra_uid0", "passwd_inline_hash", "passwd_odd_home", "passwd_system_shell"])
        txt = repr(rep)
        for secret in ("FIXTUREsalt", "notarealhashvalue", "SECRETKEY", "SUPERSECRET", "Hunter2pass"):
            self.assertNotIn(secret, txt)                                                       # nothing secret reaches the report
        uid0 = next(f for f in rep["findings"] if f["rule"] == "passwd_extra_uid0")
        self.assertIn("sysadm", uid0["title"])                                                 # ground truth: only 'sysadm' is a non-root UID 0
        self.assertEqual(len([e for e in rep["timeline"] if e["kind"] == "linux.history_command"]), 5)   # wget, reverse shell, unset, useradd, history -c

    def test_auth_log_still_flows_through_the_linux_task(self):
        line = "Mar  5 12:00:0{n} h sshd[1]: Failed password for root from 203.0.113.9 port 22 ssh2\n"
        log = "".join(line.format(n=i) for i in range(1, 7)).encode()
        ts, rep = self._go(log)
        self.assertEqual(ts["e0.authlog"]["state"], "completed")
        self.assertIn("ssh_failed_burst", {f["rule"] for f in rep["findings"]})

    def test_clean_files_have_no_findings(self):
        ts, rep = self._go(b"root:x:0:0:root:/root:/bin/bash\nnobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\nalice:x:1000:1000::/home/alice:/bin/bash\n")
        self.assertEqual([f for f in rep["findings"] if f["rule"]], [])


if __name__ == "__main__":
    unittest.main()
