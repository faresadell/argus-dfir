"""SRUM on SYNTHETIC databases (tests/fixtures/esefix.py), and on a REAL SRUDB.dat when ARGUS_SRUM_SAMPLE names one: plaso's test file
(log2timeline/plaso test_data/SRUDB.dat, Apache-2.0), which CI downloads and checks against the sha256 below. It is not committed."""
import hashlib
import os
import sys
import unittest
from pathlib import Path

sys.path[:0] = [str(Path(__file__).resolve().parents[1] / "fixtures"), str(Path(__file__).resolve().parents[2] / "packages" / "core")]
import esefix as E  # noqa: E402
from argus_core.engine.parsers import srum as SR  # noqa: E402

SAMPLE = os.environ.get("ARGUS_SRUM_SAMPLE")
SAMPLE_SHA256 = "6536ae6bb5b91f6f8f37a4af26f6cfaecc8a1f745370bfba83af7ebae6694e3e"
RCLONE = "\\Device\\HarddiskVolume3\\Users\\bob\\Downloads\\rclone.exe"
SVCHOST = "\\Device\\HarddiskVolume3\\Windows\\System32\\svchost.exe"
BOB = "S-1-5-21-1111-2222-3333-1001"


def sample(**kw):
    return E.srum({10: RCLONE, 11: SVCHOST}, {20: BOB, 21: "S-1-5-18"},
                  [(E.ole(2024, 6, 1, 10), 10, 20, 2 << 30, 1000), (E.ole(2024, 6, 1, 12), 10, 20, 5000, 10), (E.ole(2024, 6, 1, 11), 11, 21, 100, 200),
                   (E.ole(2024, 6, 1, 11), 99, 98, 1, 1)],
                  [(E.ole(2024, 6, 1, 10), 10, 20, 999, 4096), (E.ole(2024, 6, 1, 9), 11, 21, 5, 0)], **kw)


class Sid(unittest.TestCase):
    def test_sid(self):
        self.assertEqual(SR.sid(E.sid_bytes(BOB)), BOB)
        self.assertEqual(SR.sid(E.sid_bytes("S-1-5-18")), "S-1-5-18")
        self.assertIsNone(SR.sid(b"\x01\x05\0\0\0\0\0\x05"))                 # claims five sub-authorities, has none
        self.assertIsNone(SR.sid(b"\x02\x00\0\0\0\0\0\x05"))


class Synthetic(unittest.TestCase):
    def test_summary(self):
        s = SR.parse(sample(per_leaf=2))
        self.assertEqual(s["kind"], "srum")
        self.assertEqual(s["id_map"], {"entries": 4, "users": ["S-1-5-18", BOB]})
        net = s["network_usage"]
        self.assertEqual((net["records"], net["apps_total"], net["first"], net["last"]), (4, 3, "2024-06-01T10:00:00.000Z", "2024-06-01T12:00:00.000Z"))
        top = net["apps"][0]
        self.assertEqual((top["app"], top["user"], top["bytes_sent"], top["bytes_received"], top["records"]), (RCLONE, BOB, (2 << 30) + 5000, 1010, 2))
        self.assertEqual((top["first"], top["last"]), ("2024-06-01T10:00:00.000Z", "2024-06-01T12:00:00.000Z"))
        self.assertIn({"app": "(app id 99)", "user": "(user id 98)"}, [{k: a[k] for k in ("app", "user")} for a in net["apps"]])
        use = s["app_usage"]
        self.assertEqual([(a["app"], a["fg_cycles"], a["fg_bytes_read"]) for a in use["apps"]], [(RCLONE, 999, 4096), (SVCHOST, 5, 0)])
        self.assertEqual(s["errors"], [])
        self.assertFalse(s["truncated"])

    def test_tables_labelled_and_counted(self):
        s = SR.parse(sample(extra_tables=[("{DA73FB89-2BEA-4DDC-86B8-6E048C6DA477}", [(1, "AutoIncId", 4, 0)], [{1: 1}, {1: 2}])]))
        t = {x["name"]: x for x in s["tables"]}
        self.assertEqual(t[SR.NETWORK]["label"], "network data usage")
        self.assertEqual((t["{DA73FB89-2BEA-4DDC-86B8-6E048C6DA477}"]["label"], t["{DA73FB89-2BEA-4DDC-86B8-6E048C6DA477}"]["rows"]), (None, 2))
        self.assertNotIn("MSysObjids", t)

    def test_other_ese_database_is_listed_not_interpreted(self):
        b = E.Builder()
        b.table("Containers", [(1, "ContainerId", 4, 0)], [{1: 1}])
        s = SR.parse(b.build())
        self.assertEqual(s["kind"], "unrecognised")
        self.assertEqual([t["name"] for t in s["tables"]], ["Containers"])
        self.assertNotIn("network_usage", s)

    def test_dirty_state_reported(self):
        self.assertEqual(SR.parse(sample(state=2))["database"]["state"], "dirty_shutdown")


@unittest.skipUnless(SAMPLE, "ARGUS_SRUM_SAMPLE not set: real SRUDB.dat test NOT run")
class Reference(unittest.TestCase):
    """Values checked by hand against the same file decoded independently (row counts per table; one application's totals)."""

    @classmethod
    def setUpClass(cls):
        data = Path(SAMPLE).read_bytes()
        if hashlib.sha256(data).hexdigest() != SAMPLE_SHA256:
            raise AssertionError("ARGUS_SRUM_SAMPLE is not the pinned plaso SRUDB.dat (sha256 mismatch)")
        cls.s = SR.parse(data)

    def test_database(self):
        s = self.s
        self.assertEqual((s["kind"], s["database"]["format_version"], s["database"]["page_size"], s["database"]["state"]), ("srum", "0x620", 4096, "clean_shutdown"))
        self.assertEqual(s["errors"], [])
        self.assertEqual(s["id_map"]["entries"], 5895)
        self.assertIn("S-1-5-18", s["id_map"]["users"])

    def test_tables(self):
        s = self.s
        self.assertEqual((s["network_usage"]["records"], s["app_usage"]["records"]), (1840, 16183))
        rows = {t["name"]: t.get("rows") for t in s["tables"]}
        self.assertEqual((rows[SR.CONNECTIVITY], rows["{5C8CF1C7-7257-4F13-B223-970EF5939312}"]), (260, 2851))
        self.assertEqual((s["network_usage"]["first"], s["network_usage"]["last"]), ("2017-11-05T11:32:00.000Z", "2018-01-02T13:40:00.000Z"))

    def test_application_totals(self):
        ssh = next(a for a in self.s["network_usage"]["apps"] if a["app"].endswith("\\cygwin\\bin\\ssh.exe"))
        self.assertEqual((ssh["bytes_sent"], ssh["bytes_received"], ssh["records"]), (91718978, 0, 2))
        self.assertTrue(ssh["user"].startswith("S-1-5-21-"))


if __name__ == "__main__":
    unittest.main()
