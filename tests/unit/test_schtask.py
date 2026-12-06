"""Task Scheduler XML parser on SYNTHETIC task files in the documented schema (tests/fixtures/winfix.py): FIXTURE tests, not files from a
real system. Includes the refusal of document type declarations (entity expansion attacks)."""
import sys
import unittest
from pathlib import Path

sys.path[:0] = [str(Path(__file__).resolve().parents[1] / "fixtures"), str(Path(__file__).resolve().parents[2] / "packages" / "core")]
import winfix as W  # noqa: E402
from argus_core.engine.parsers import schtask as ST  # noqa: E402


class Parse(unittest.TestCase):
    def test_fields_in_utf16_and_utf8(self):
        for enc in ("utf-16", "utf-8", "utf-16-le"):
            d = W.task_xml(command="%LOCALAPPDATA%\\upd\\u.exe", arguments="-q", hidden=True, encoding=enc,
                           triggers="<BootTrigger/><TimeTrigger><StartBoundary>2024-06-01T03:10:00Z</StartBoundary>"
                                    "<Repetition><Interval>PT5M</Interval></Repetition></TimeTrigger>")
            self.assertTrue(ST.detect(d[:2048]), enc)
            p = ST.parse(d)
            self.assertEqual((p["uri"], p["author"], p["hidden"], p["enabled"]), ("\\Microsoft\\Windows\\DiskCleanup\\SilentCleanup", "CORP\\bob", True, True))
            self.assertEqual(p["actions"], [{"kind": "Exec", "command": "%LOCALAPPDATA%\\upd\\u.exe", "arguments": "-q", "working_dir": ""}])
            self.assertEqual([(t["kind"], t["start"], t["repetition"]) for t in p["triggers"]],
                             [("BootTrigger", None, None), ("TimeTrigger", "2024-06-01T03:10:00Z", "PT5M")])
            self.assertEqual((p["principal"]["user"], p["principal"]["user_name"], p["principal"]["run_level"]), ("S-1-5-18", "SYSTEM", "HighestAvailable"))
            self.assertEqual((p["registered"], p["registered_zone"]), ("2024-06-01T03:04:05", "local_unknown"))
        self.assertEqual(ST.parse(W.task_xml(date="2024-06-01T03:04:05Z"))["registered_zone"], "utc_or_offset")

    def test_refusals(self):
        bomb = (b'<?xml version="1.0"?><!DOCTYPE t [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;">]>'
                b'<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">&b;</Task>')
        xxe = b'<!DOCTYPE t [<!ENTITY x SYSTEM "file:///etc/passwd">]><Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">&x;</Task>'
        for d in (bomb, xxe):
            with self.assertRaisesRegex(ValueError, "document type declaration"):
                ST.parse(d)
        for d in (b"<Task>", b'<Other xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task"/>', b"\xff\xfe\x00\xd8", b"<a>&undefined;</a>"):
            with self.assertRaises(ValueError):
                ST.parse(d)
        self.assertFalse(ST.detect(b"<html><body>Task</body></html>"))


if __name__ == "__main__":
    unittest.main()
