"""utmp/wtmp/btmp parser. The oracle test feeds util-linux `utmpdump -r` (an independent writer of the binary layout) and checks every field;
the other tests use SYNTHETIC records from tests/fixtures/linuxfix.py."""
import calendar
import shutil
import subprocess
import sys
import time
import unittest
from pathlib import Path

sys.path[:0] = [str(Path(__file__).resolve().parents[1] / "fixtures"), str(Path(__file__).resolve().parents[2] / "packages" / "core")]
import linuxfix as L  # noqa: E402
from argus_core.engine.classify import classify_head  # noqa: E402
from argus_core.engine.parsers import utmp as U  # noqa: E402

DUMP = """[2] [00000] [~~  ] [reboot  ] [~           ] [6.8.0-49-generic    ] [0.0.0.0        ] [2026-11-30T08:00:00,000000+00:00]
[7] [01234] [ts/0] [alice   ] [pts/0       ] [203.0.113.7         ] [203.0.113.7    ] [2026-11-30T09:15:30,123456+00:00]
[8] [01234] [ts/0] [        ] [pts/0       ] [                    ] [0.0.0.0        ] [2026-11-30T10:00:00,000000+00:00]
[7] [02222] [ts/1] [root    ] [pts/1       ] [2001:db8::5         ] [2001:db8::5    ] [2026-11-30T11:00:00,000000+00:00]
[6] [03333] [    ] [admin   ] [ssh:notty   ] [198.51.100.9        ] [198.51.100.9   ] [2026-11-30T12:00:01,000000+00:00]
"""


def t(s):
    return calendar.timegm(time.strptime(s, "%Y-%m-%dT%H:%M:%S"))


class Oracle(unittest.TestCase):
    @unittest.skipUnless(shutil.which("utmpdump"), "util-linux utmpdump not installed")
    def test_utmpdump_written_file(self):
        data = subprocess.run(["utmpdump", "-r"], input=DUMP.encode(), capture_output=True, check=True).stdout
        self.assertEqual(len(data), 5 * 384)
        self.assertEqual(classify_head(data[:2048], len(data))["evidence_type"], "linux_utmp")
        p = U.parse(data)
        got = [(r["type"], r["pid"], r["line"], r["user"], r["host"], r["time"], r["ip"]) for r in p["records"]]
        self.assertEqual(got, [
            ("BOOT_TIME", 0, "~", "reboot", "6.8.0-49-generic", "2026-11-30T08:00:00.000000Z", None),
            ("USER_PROCESS", 1234, "pts/0", "alice", "203.0.113.7", "2026-11-30T09:15:30.123456Z", "203.0.113.7"),
            ("DEAD_PROCESS", 1234, "pts/0", "", "", "2026-11-30T10:00:00.000000Z", None),
            ("USER_PROCESS", 2222, "pts/1", "root", "2001:db8::5", "2026-11-30T11:00:00.000000Z", "2001:db8::5"),
            ("LOGIN_PROCESS", 3333, "ssh:notty", "admin", "198.51.100.9", "2026-11-30T12:00:01.000000Z", "198.51.100.9")])
        self.assertEqual((p["malformed"], p["zeroed_records"], p["time_reversals"]), (0, 0, []))


class Synthetic(unittest.TestCase):
    def test_zeroed_run_between_records_but_not_trailing(self):
        a = L.utmp_record(7, t("2026-11-30T09:00:00"), pid=1, line="pts/0", user="alice", host="10.0.0.2", ip="10.0.0.2")
        b = L.utmp_record(8, t("2026-11-30T10:00:00"), pid=1, line="pts/0")
        p = U.parse(a + b"\0" * 384 * 3 + b + b"\0" * 384 * 4)
        self.assertEqual(p["zeroed_runs"], [{"from_index": 1, "to_index": 3, "records": 3}])
        self.assertEqual(p["zeroed_records"], 3)

    def test_time_reversal_and_clock_change(self):
        recs = [L.utmp_record(7, t("2026-11-30T09:00:00"), line="pts/0", user="a"),
                L.utmp_record(7, t("2026-11-29T01:00:00"), line="pts/1", user="b"),         # 32 h back: reversal
                L.utmp_record(4, t("2026-11-29T01:00:00"), line="", user="", ut_id=""),       # OLD_TIME
                L.utmp_record(3, t("2026-11-28T00:00:00"), line="", user=""),                 # NEW_TIME: recorded clock change
                L.utmp_record(7, t("2026-11-28T00:00:05"), line="pts/2", user="c")]
        p = U.parse(b"".join(recs))
        self.assertEqual([(r["index"], r["seconds_back"]) for r in p["time_reversals"]], [(1, 32 * 3600)])

    def test_malformed_and_detect(self):
        good = L.utmp_record(7, t("2026-11-30T09:00:00"), line="pts/0", user="a")
        bad = L.utmp_record(42, t("2026-11-30T09:00:00"), line="pts/0", user="b")       # unknown type
        p = U.parse(good + bad + good)
        self.assertEqual((len(p["records"]), p["malformed"]), (2, 1))
        self.assertFalse(U.detect(good, 384 * 2 + 1))                                    # not a multiple of 384
        self.assertFalse(U.detect(bad + good, 768))                                      # first record must be valid
        self.assertFalse(U.detect(b"\0" * 384, 384))
        self.assertNotEqual(classify_head(b"A" * 768, 768)["evidence_type"], "linux_utmp")
        with self.assertRaises(ValueError):
            U.parse(b"\0" * 768)


if __name__ == "__main__":
    unittest.main()
