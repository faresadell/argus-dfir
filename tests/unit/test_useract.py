"""User activity keys (UserAssist, RunMRU, TypedPaths, BAM/DAM, services) on SYNTHETIC hives laid out from libyal winreg-kb
(tests/fixtures/uafix.py): FIXTURE tests, not data from a Windows system."""
import struct
import sys
import unittest
from pathlib import Path

sys.path[:0] = [str(Path(__file__).resolve().parents[1] / "fixtures"), str(Path(__file__).resolve().parents[2] / "packages" / "core")]
import uafix as U  # noqa: E402
import winfix as W  # noqa: E402
from argus_core.engine.parsers import regf as RG  # noqa: E402
from argus_core.engine.parsers import useract as UA  # noqa: E402


class Records(unittest.TestCase):
    def test_names(self):
        self.assertEqual(UA.ua_name("{1NP14R77-02R7-4R5Q-O744-2RO1NR5198O7}\\pzq.rkr"), "%System32%\\cmd.exe")
        self.assertEqual(UA.ua_name("P:\\Hfref\\obo\\Qbjaybnqf\\n.rkr"), "C:\\Users\\bob\\Downloads\\a.exe")
        self.assertEqual(UA.ua_name("{01234567-0000-0000-0000-000000000000}\\k.rkr"), "{01234567-0000-0000-0000-000000000000}\\x.exe")

    def test_win7_and_xp_records(self):
        self.assertEqual(UA.ua_record(U.ua_rec(4, W.ft(2024, 6, 1, 10), 2, 1500)),
                         {"run_count": 4, "focus_count": 2, "focus_ms": 1500, "last_run": "2024-06-01T10:00:00.000Z"})
        xp = struct.pack("<IIQ", 1, 7, W.ft(2008, 1, 2))
        self.assertEqual(UA.ua_record(xp), {"run_count": 2, "focus_count": None, "focus_ms": None, "last_run": "2008-01-02T00:00:00.000Z"})
        self.assertIsNone(UA.ua_record(b"\0" * 20))
        self.assertIsNone(UA.ua_record(U.ua_rec(1, 0))["last_run"])


class Ntuser(unittest.TestCase):
    def setUp(self):
        self.h = RG.Hive(U.ntuser([(U.EXE_GUID, "{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\\cmd.exe", 3, W.ft(2024, 6, 1, 10)),
                                   (U.LNK_GUID, "{0139D44E-6AFE-49F2-8690-3DAFCAE6FFB8}\\Accessories\\Paint.lnk", 1, W.ft(2024, 6, 1, 9))],
                                  ["powershell -w hidden -enc SQBFAFgA", "notepad", "calc"], ["C:\\Temp", "\\\\fs1\\share"],
                                  xp_record=("C:\\old.exe", struct.pack("<IIQ", 1, 6, W.ft(2008, 1, 2)))))

    def test_userassist(self):
        ua = UA.from_hive(self.h)
        got = sorted((u["name"], u["kind"], u["run_count"]) for u in ua["userassist"])
        self.assertEqual(got, [("%CommonPrograms%\\Accessories\\Paint.lnk", "shortcut", 1), ("%System32%\\cmd.exe", "executable", 3),
                               ("C:\\old.exe", "executable", 1)])
        self.assertIsNone(ua["control_set"])
        self.assertEqual((ua["bam"], ua["services"]), ([], []))

    def test_runmru_order_and_typed_paths(self):
        ua = UA.from_hive(self.h)
        self.assertEqual([(m["position"], m["command"]) for m in ua["run_mru"]], [(0, "powershell -w hidden -enc SQBFAFgA"), (1, "notepad"), (2, "calc")])
        self.assertEqual(ua["run_mru"][0]["key_last_written"], "2024-06-01T03:04:05.000Z")
        self.assertIsNone(ua["run_mru"][1]["key_last_written"])                   # only the newest entry gets the key time
        self.assertEqual([p["path"] for p in ua["typed_paths"]], ["C:\\Temp", "\\\\fs1\\share"])

    def test_hive_without_any(self):
        self.assertIsNone(UA.from_hive(RG.Hive(W.build_hive({"name": "ROOT", "children": [{"name": "Software"}]}))))


class System(unittest.TestCase):
    def test_bam_and_services_from_current_control_set(self):
        h = RG.Hive(U.system([("S-1-5-21-1-2-3-1001", "\\Device\\HarddiskVolume3\\Users\\bob\\AppData\\Local\\Temp\\x.exe", W.ft(2024, 6, 1, 12))],
                             [("evil", "cmd.exe /c whoami", 3), ("Dnscache", "%SystemRoot%\\system32\\svchost.exe -k NetworkService", 2)], current=2))
        ua = UA.from_hive(h)
        self.assertEqual(ua["control_set"], "ControlSet002")
        self.assertEqual(ua["bam"], [{"source": "bam", "sid": "S-1-5-21-1-2-3-1001", "path": "\\Device\\HarddiskVolume3\\Users\\bob\\AppData\\Local\\Temp\\x.exe",
                                      "last_run": "2024-06-01T12:00:00.000Z"}])
        self.assertEqual([(s["name"], s["start"]) for s in ua["services"]], [("evil", 3), ("Dnscache", 2)])

    def test_legacy_bam_location(self):
        h = RG.Hive(U.system([("S-1-5-18", "\\Device\\HarddiskVolume3\\Windows\\System32\\svchost.exe", W.ft(2018, 5, 1))], legacy_bam=True))
        self.assertEqual(len(UA.from_hive(h)["bam"]), 1)

    def test_regf_parse_carries_user_activity(self):
        out = RG.parse(U.system([], [("svc", "C:\\ProgramData\\x\\svc.exe", 2)]))
        self.assertEqual(out["user_activity"]["totals"]["services"], 1)
        self.assertIsNone(RG.parse(W.build_hive({"name": "ROOT", "children": [{"name": "Software"}]}))["user_activity"])


if __name__ == "__main__":
    unittest.main()
