"""WebCache on SYNTHETIC databases (tests/fixtures/esefix.py), and on a REAL WebCacheV01.dat when ARGUS_WEBCACHE_SAMPLE names one: plaso's
test file (log2timeline/plaso test_data/WebCacheV01.dat, Apache-2.0, 32 KiB pages), which CI downloads and checks against the sha256 below.
It is not committed."""
import hashlib
import os
import sys
import unittest
from pathlib import Path

sys.path[:0] = [str(Path(__file__).resolve().parents[1] / "fixtures"), str(Path(__file__).resolve().parents[2] / "packages" / "core")]
import esefix as E  # noqa: E402
from argus_core.engine.parsers import esekind as EK  # noqa: E402
from argus_core.engine.parsers import webcache as WC  # noqa: E402

SAMPLE = os.environ.get("ARGUS_WEBCACHE_SAMPLE")
SAMPLE_SHA256 = "2713e7ff413c69659442c5dcb0f23f41230fa76bf760b8aeac0ffd430d10c83e"


def sample():
    return E.webcache([(1, "History", [("Visited: alice@http://203.0.113.50/login.php?token=Hunter2pass", E.ft(2024, 6, 1, 10), E.ft(2024, 6, 1, 10), 3, None),
                                       ("Visited: alice@https://intranet.example/", E.ft(2024, 6, 1, 12), E.ft(2024, 6, 1, 12), 9, None),
                                       ("not a visit record", E.ft(2024, 6, 1), 0, 1, None)]),
                       (2, "iedownload", [("iedownload:{X}", E.ft(2024, 6, 1, 11), 0, 1,
                                           E.download_blob("http://example.com/page", "application/octet-stream", "C:\\cache\\a[1].exe",
                                                           "http://203.0.113.50/a.exe", "C:\\Users\\alice\\Downloads\\a.exe"))]),
                       (3, "Cookies", [("Cookie:alice@pastebin.com/", E.ft(2024, 6, 1), 0, 1, None)]),
                       (4, "MSHist012024060120240602", [(":2024060120240602: alice@https://intranet.example/", E.ft(2024, 6, 1, 12), E.ft(2024, 6, 1, 14), 1, None)])])


class Strings(unittest.TestCase):
    def test_download_roles_by_shape(self):
        d = WC.download_strings(E.download_blob("https://a.example/p", "application/pdf", "C:\\c\\x[1].pdf", "https://b.example/x.pdf?sig=abc", "D:\\Out\\x.pdf"))
        self.assertEqual((d["referrer"], d["source_url"], d["saved_to"], d["mime"]), ("https://a.example/p", "https://b.example/x.pdf?[QUERY]", "D:\\Out\\x.pdf", "application/pdf"))
        one = WC.download_strings(E.download_blob("https://b.example/x.zip", "C:\\Users\\a\\x.zip"))
        self.assertEqual((one["referrer"], one["source_url"]), (None, "https://b.example/x.zip"))
        self.assertEqual(WC.download_strings(None)["strings"], [])

    def test_host(self):
        self.assertEqual(WC.host("http://WWW.Example.com:8080/x"), "www.example.com")
        self.assertIsNone(WC.host("not a url"))


class Synthetic(unittest.TestCase):
    def test_summary(self):
        s = EK.parse(sample())
        self.assertEqual((s["kind"], s["profiles"], s["history_total"], s["cookie_domains"]), ("webcache", ["alice"], 3, ["pastebin.com"]))
        self.assertEqual([c["kind"] for c in s["containers"]], ["history", "download", "cookies", "history_period"])
        h = s["history"][0]
        self.assertEqual((h["url"], h["user"], h["access_count"], h["accessed"], h["period"]), ("https://intranet.example/", "alice", 9, "2024-06-01T12:00:00.000Z", False))
        self.assertIn("http://203.0.113.50/login.php?[QUERY]", [x["url"] for x in s["history"]])
        self.assertNotIn("Hunter2pass", repr(s))
        d = s["downloads"][0]
        self.assertEqual((d["source_url"], d["saved_to"], d["accessed"], d["entry"]), ("http://203.0.113.50/a.exe", "C:\\Users\\alice\\Downloads\\a.exe", "2024-06-01T11:00:00.000Z", 1))

    def test_srum_and_other_databases_are_not_webcache(self):
        self.assertEqual(EK.parse(E.srum({1: "x"}, {2: "S-1-5-18"}, [], []))["kind"], "srum")
        b = E.Builder()
        b.table("Containers", [(1, "Other", 4, 0)], [{1: 1}])
        self.assertEqual(EK.parse(b.build())["kind"], "unrecognised")


@unittest.skipUnless(SAMPLE, "ARGUS_WEBCACHE_SAMPLE not set: real WebCacheV01.dat test NOT run")
class Reference(unittest.TestCase):
    """Values checked by hand against the same file (container list, visit and download records)."""

    @classmethod
    def setUpClass(cls):
        data = Path(SAMPLE).read_bytes()
        if hashlib.sha256(data).hexdigest() != SAMPLE_SHA256:
            raise AssertionError("ARGUS_WEBCACHE_SAMPLE is not the pinned plaso WebCacheV01.dat (sha256 mismatch)")
        cls.s = EK.parse(data)

    def test_database(self):
        s = self.s
        self.assertEqual((s["kind"], s["database"]["page_size"], s["profiles"], s["errors"], s["truncated"]), ("webcache", 32768, ["test"], [], False))
        self.assertEqual(sum(c["entries"] for c in s["containers"]), 1549)
        self.assertEqual(len(s["containers"]), 21)

    def test_history(self):
        s = self.s
        self.assertEqual(s["history_total"], 113)
        v = [h for h in s["history"] if h["url"] == "http://www.forensicswiki.org/wiki/Libssca" and not h["period"]]
        self.assertEqual({h["accessed"] for h in v}, {"2014-05-12T07:32:51.272Z"})
        self.assertIn("plaso.kiddaland.net", s["cookie_domains"])

    def test_downloads(self):
        d = sorted(self.s["downloads"], key=lambda x: x["saved_to"])
        self.assertEqual([x["saved_to"] for x in d], ["C:\\Users\\test\\Downloads\\Windows Prefetch File (PF) format.pdf",
                                                      "C:\\Users\\test\\Downloads\\Windows SuperFetch (DB) format.pdf"])
        self.assertEqual(d[0]["referrer"], "http://www.forensicswiki.org/wiki/Windows_Prefetch_File_Format")
        self.assertTrue(d[0]["source_url"].startswith("https://googledrive.com/host/"))
        self.assertEqual((d[0]["mime"], d[0]["accessed"]), ("application/pdf", "2014-05-12T07:33:03.037Z"))


if __name__ == "__main__":
    unittest.main()
