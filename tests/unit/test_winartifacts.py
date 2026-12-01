"""Windows artifact parsers against SYNTHETIC fixtures (tests/fixtures/winfix.py: built from the public layouts, independent of the parsers). FIXTURE tests: they prove the documented
layouts are honoured and hostile input is rejected cleanly; they are not captures from a real Windows system."""
import random
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "fixtures"))
import support  # noqa: E402,F401
import winfix as W  # noqa: E402
from argus_core.engine.parsers import lnk, prefetch, regf  # noqa: E402

T1, T2, T3 = W.ft(2024, 3, 1, 8, 30, 15, 250000), W.ft(2024, 3, 2, 9, 0, 0), W.ft(2024, 3, 3, 10, 45, 59)


def hive_tree():
    run = {"name": "Run", "ts": T2, "values": [("Updater", W.reg_sz("C:\\Users\\bob\\AppData\\Roaming\\upd.exe -silent")), ("Flag", W.reg_dword(7))]}
    cv = {"name": "CurrentVersion", "children": [{"name": "Windows", "children": []}, run]}
    # Windows\CurrentVersion\Run: build the nested path explicitly
    cv = {"name": "CurrentVersion", "children": [run]}
    ms = {"name": "Microsoft", "children": [{"name": "Windows", "children": [cv]}]}
    inv = {"name": "InventoryApplicationFile", "children": [
        {"name": "evil.exe|0123", "ts": T3, "values": [("LowerCaseLongPath", W.reg_sz("c:\\users\\bob\\downloads\\evil.exe")), ("Name", W.reg_sz("evil.exe")),
                                                     ("FileId", W.reg_sz("0000" + "ab" * 20)), ("Size", W.reg_dword(4096)), ("Publisher", W.reg_sz(""))]}]}
    return {"name": "ROOT", "ts": T1, "children": [ms, {"name": "Root", "children": [inv]}]}


class Registry(unittest.TestCase):
    def test_tree_values_autorun_and_amcache_ground_truth(self):
        r = regf.parse(W.build_hive(hive_tree(), name="SYNTH"))
        self.assertEqual((r["hive_name"], r["root_key"], r["checksum_ok"], r["dirty"], r["last_written"]), ("SYNTH", "ROOT", True, False, "2024-03-09T10:00:00.000Z"))
        self.assertEqual(sorted(r["root_subkeys"]), ["Microsoft", "Root"])
        self.assertEqual(r["autoruns"], [{"key": "Microsoft\\Windows\\CurrentVersion\\Run", "name": "Updater", "type": "REG_SZ", "data": "C:\\Users\\bob\\AppData\\Roaming\\upd.exe -silent",
                                          "key_last_written": "2024-03-02T09:00:00.000Z"},
                                         {"key": "Microsoft\\Windows\\CurrentVersion\\Run", "name": "Flag", "type": "REG_DWORD", "data": None, "key_last_written": "2024-03-02T09:00:00.000Z"}])
        e = r["amcache"]["entries"][0]
        self.assertEqual((e["path"], e["name"], e["sha1"], e["size"], e["key_last_written"]), ("c:\\users\\bob\\downloads\\evil.exe", "evil.exe", "ab" * 20, 4096, "2024-03-03T10:45:59.000Z"))

    def test_inline_and_large_values(self):
        big = "x" * 300
        h = regf.Hive(W.build_hive({"name": "R", "values": [("d", W.reg_dword(0xDEADBEEF)), ("s", W.reg_sz(big)), ("b", W.reg_bin(b"\x01\x02"))]}))
        v = {x["name"]: x for x in h.values(h.root())}
        self.assertEqual((v["d"]["data"], v["s"]["data"], v["b"]["data"]), (0xDEADBEEF, big, "0102"))

    def test_dirty_hive_and_bad_checksum_are_reported(self):
        d = bytearray(W.build_hive(hive_tree()))
        d[8:12] = (9).to_bytes(4, "little")
        r = regf.parse(bytes(d))
        self.assertTrue(r["dirty"])
        self.assertFalse(r["checksum_ok"])

    def test_hostile_inputs_only_raise_valueerror(self):
        good = W.build_hive(hive_tree())
        rnd = random.Random(11)
        cases = [b"", b"regf", good[:4096], good[:5000], b"regf" + b"\xff" * 5000]
        for _ in range(250):
            b = bytearray(good)
            for _ in range(rnd.randint(1, 20)):
                b[rnd.randrange(4096, len(b))] = rnd.randrange(256)
            cases.append(bytes(b))
        for c in cases:
            try:
                regf.parse(c)
            except ValueError:
                pass


class Lnk(unittest.TestCase):
    def test_ground_truth(self):
        d = W.build_lnk(local_path="C:\\Windows\\System32\\cmd.exe", created=T1, accessed=T2, written=T3, size=289792, args="/c whoami > o.txt", workdir="C:\\Temp")
        r = lnk.parse(d)
        self.assertEqual((r["created"], r["accessed"], r["written"], r["target_size"]), ("2024-03-01T08:30:15.250Z", "2024-03-02T09:00:00.000Z", "2024-03-03T10:45:59.000Z", 289792))
        self.assertEqual((r["local_path"], r["arguments"], r["working_dir"], r["relative_path"]), ("C:\\Windows\\System32\\cmd.exe", "/c whoami > o.txt", "C:\\Temp", ".\\cmd.exe"))
        self.assertEqual(r["volume"], {"drive_type": "fixed", "serial": "A1B2C3D4", "label": "OS"})
        self.assertEqual(r["tracker"], {"machine_id": "WORKSTATION-7", "volume_droid": "11111111-2222-3333-4444-555555555555", "file_droid": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"})
        self.assertEqual(r["errors"], [])

    def test_ansi_strings_and_hostile(self):
        d = W.build_lnk(local_path="D:\\a.txt", created=T1, accessed=T1, written=T1, size=1, unicode_strings=False)
        self.assertEqual(lnk.parse(d)["relative_path"], ".\\a.txt")
        rnd = random.Random(5)
        for c in [b"", d[:30], d[:100], b"\x4c\x00\x00\x00" + b"\xff" * 300] + [bytes(bytearray(d[:i] + bytes([rnd.randrange(256)]) + d[i + 1:])) for i in range(0, len(d), 7)]:
            try:
                lnk.parse(c)
            except ValueError:
                pass
        with self.assertRaises(ValueError):
            lnk.parse(b"not a link" * 20)


class Prefetch(unittest.TestCase):
    FILES = ["\\VOLUME{01d9}\\WINDOWS\\SYSTEM32\\NTDLL.DLL", "\\VOLUME{01d9}\\USERS\\BOB\\DOWNLOADS\\EVIL.EXE"]

    def build(self, v):
        runs = [T3, T2, T1] if v == 26 else [T3]
        return W.build_prefetch(v, exe="EVIL.EXE", path_hash="1A2B3C4D", run_count=5, last_runs=runs, files=self.FILES, volume_device="\\DEVICE\\HARDDISKVOLUME2",
                                volume_serial=0x1234ABCD, volume_created=T1)

    def test_versions_ground_truth(self):
        for v in (17, 23, 26):
            r = prefetch.parse(self.build(v))
            self.assertEqual((r["version"], r["executable"], r["path_hash"], r["run_count"]), (v, "EVIL.EXE", "1A2B3C4D", 5), v)
            self.assertEqual(r["last_runs"][0], "2024-03-03T10:45:59.000Z")
            self.assertEqual(r["files_referenced"], self.FILES)
            self.assertEqual(r["volumes"], [{"device": "\\DEVICE\\HARDDISKVOLUME2", "created": "2024-03-01T08:30:15.250Z", "serial": "1234ABCD"}], v)
        self.assertEqual(len(prefetch.parse(self.build(26))["last_runs"]), 3)

    def test_mam_and_unknown_versions_are_refused_precisely(self):
        with self.assertRaisesRegex(ValueError, "MAM"):
            prefetch.parse(b"MAM\x04" + b"\x00" * 200)
        d = bytearray(self.build(23))
        d[0:4] = (30).to_bytes(4, "little")
        with self.assertRaisesRegex(ValueError, "unsupported prefetch version 30"):
            prefetch.parse(bytes(d))

    def test_hostile(self):
        good = self.build(23)
        rnd = random.Random(3)
        for c in [b"", good[:20], good[:0x90], b"\x17\x00\x00\x00SCCA" + b"\xff" * 400] + [bytes(bytearray(good[:i] + bytes([rnd.randrange(256)]) + good[i + 1:])) for i in range(0, len(good), 5)]:
            try:
                prefetch.parse(c)
            except ValueError:
                pass


if __name__ == "__main__":
    unittest.main()


class Evtx(unittest.TestCase):
    EVENTS = [
        dict(provider="Microsoft-Windows-Security-Auditing", event_id=4625, level=0, ts=W.ft(2024, 3, 5, 12, 0, 1), record_id=101, channel="Security", computer="WS-01", sid="S-1-5-18",
             data=[("TargetUserName", "administrator"), ("IpAddress", "203.0.113.9"), ("LogonType", "3")]),
        dict(provider="Microsoft-Windows-Security-Auditing", event_id=4625, level=0, ts=W.ft(2024, 3, 5, 12, 0, 2), record_id=102, channel="Security", computer="WS-01",
             data=[("TargetUserName", "administrator"), ("IpAddress", "203.0.113.9"), ("LogonType", "3")]),
        dict(provider="Microsoft-Windows-Security-Auditing", event_id=4624, level=0, ts=W.ft(2024, 3, 5, 12, 0, 9), record_id=103, channel="Security", computer="WS-01",
             data=[("TargetUserName", "administrator"), ("IpAddress", "203.0.113.9"), ("LogonType", "3")]),
        dict(provider="Service Control Manager", event_id=7045, level=4, ts=W.ft(2024, 3, 5, 12, 5, 0), record_id=104, channel="System", computer="WS-01",
             data=[("ServiceName", "WinUpdateSvc"), ("ImagePath", "C:\\Users\\Public\\svc.exe"), ("ServiceType", "user mode service")]),
        dict(provider="Microsoft-Windows-Eventlog", event_id=1102, level=4, ts=W.ft(2024, 3, 5, 12, 6, 0), record_id=105, channel="Security", computer="WS-01", data=[("SubjectUserName", "administrator")]),
    ]

    def test_ground_truth_events_templates_and_back_references(self):
        from argus_core.engine.parsers import evtx
        r = evtx.parse(W.build_evtx(self.EVENTS))
        self.assertEqual((r["chunks"], r["chunks_bad"], r["records_total"], r["records_decoded"], r["records_failed"], r["header_crc_ok"], r["errors"]), (1, 0, 5, 5, 0, True, []))
        e = r["events"]
        self.assertEqual([x["event_id"] for x in e], [4625, 4625, 4624, 7045, 1102])
        self.assertEqual(e[0]["provider"], "Microsoft-Windows-Security-Auditing")
        self.assertEqual((e[0]["computer"], e[0]["channel"], e[0]["record_id"], e[0]["time_created"], e[0]["level"], e[0]["user_sid"]), ("WS-01", "Security", 101, "2024-03-05T12:00:01.000Z", 0, "S-1-5-18"))
        self.assertEqual(e[0]["data"], {"TargetUserName": "administrator", "IpAddress": "203.0.113.9", "LogonType": "3"})       # 2nd/3rd records reuse the template by back-reference
        self.assertEqual(e[1]["data"]["IpAddress"], "203.0.113.9")
        self.assertEqual(e[3]["data"], {"ServiceName": "WinUpdateSvc", "ImagePath": "C:\\Users\\Public\\svc.exe", "ServiceType": "user mode service"})
        self.assertEqual((e[0]["process_id"], e[0]["thread_id"]), (4, 8))

    def test_chunk_crc_mismatch_is_reported_but_records_still_framed(self):
        from argus_core.engine.parsers import evtx
        r = evtx.parse(W.build_evtx(self.EVENTS, corrupt_chunk_crc=True))
        self.assertEqual(r["chunks_bad"], 1)
        self.assertTrue(any("CRC mismatch" in x for x in r["errors"]))
        self.assertEqual(r["records_decoded"], 5)

    def test_hostile_inputs_never_crash(self):
        from argus_core.engine.parsers import evtx
        good = W.build_evtx(self.EVENTS)
        rnd = random.Random(9)
        cases = [b"", b"ElfFile\x00", good[:4096], good[:5000], good[:0x1300]]
        for _ in range(400):
            b = bytearray(good)
            for _ in range(rnd.randint(1, 15)):
                b[rnd.randrange(0x1000, 0x1000 + 0x700)] = rnd.randrange(256)
            cases.append(bytes(b))
        for c in cases:
            try:
                evtx.parse(c)
            except ValueError:
                pass
