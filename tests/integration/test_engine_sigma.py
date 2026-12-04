"""Sigma evaluation (engine/sigma.py) over the ARGUS EVTX parser.
  PURE    - the evaluator's semantics (modifiers, wildcards, conditions, refusals) on hand-written events and rules: ground truth by construction.
  FIXTURE - synthetic EVTX logs (tests/fixtures/winfix.py, built from the public layout) through API -> runner -> engine with the shipped ARGUS baseline
            rules and an operator rule directory. No external tool is involved, so nothing here is skipped."""
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent), str(HERE.parent / "fixtures")]
import test_engine_investigate as _ti  # noqa: E402
import test_engine_windows as _tw  # noqa: E402
import winfix as W  # noqa: E402
from argus_core.engine import sigma as S  # noqa: E402
from argus_core.engine.report import verify_report  # noqa: E402

SYSMON = "Microsoft-Windows-Sysmon/Operational"
SEC = "Microsoft-Windows-Security-Auditing"


def ev(eid, channel="Security", rid=1, **data):
    return {"event_id": eid, "channel": channel, "provider": "p", "record_id": rid, "time_created": "2024-03-05T12:00:00Z", "computer": "WS-01", "data": data, "data_unnamed": []}


def rule(detection, logsource=None, **kw):
    return S.compile_rule({"title": "t", "logsource": logsource or {"product": "windows", "service": "security"}, "detection": detection, **kw})


class Semantics(unittest.TestCase):
    def test_modifiers_and_wildcards(self):
        e = ev(4688, Image="C:\\Windows\\System32\\cmd.exe", CommandLine="cmd /c whoami /all", IpAddress="10.1.2.3", Count="7")
        cases = [({"Image|endswith": "\\cmd.exe"}, True), ({"Image|startswith": "c:\\windows"}, True), ({"Image": "*\\system32\\\\*"}, True), ({"Image": "*\\system32\\*"}, False),
                 ({"Image": "cmd.exe"}, False), ({"CommandLine|contains|all": ["whoami", "/all"]}, True), ({"CommandLine|contains|all": ["whoami", "/priv"]}, False),
                 ({"CommandLine|re": r"who\w+"}, True), ({"IpAddress|cidr": "10.0.0.0/8"}, True), ({"IpAddress|cidr": "192.168.0.0/16"}, False),
                 ({"Count|gt": 5}, True), ({"Count|lt": 5}, False), ({"Missing": None}, True), ({"Image": None}, False), ({"CommandLine|windash|contains": " -all"}, True),
                 ({"Image": "C:\\Windows\\System32\\cmd.ex?"}, True), ({"EventID": [4624, 4688]}, True), ({"EventID": 4624}, False)]
        for sel, want in cases:
            self.assertEqual(rule({"s": sel, "condition": "s"})["match"](e), want, sel)

    def test_escaped_wildcard_is_literal(self):
        self.assertTrue(rule({"s": {"F": "a\\*b"}, "condition": "s"})["match"](ev(1, F="a*b")))
        self.assertFalse(rule({"s": {"F": "a\\*b"}, "condition": "s"})["match"](ev(1, F="axxb")))

    def test_conditions(self):
        det = {"a": {"A": "1"}, "b": {"B": "1"}, "c": {"C": "1"}, "sel_x": {"X": "1"}, "sel_y": {"Y": "1"}}
        e = ev(1, A="1", B="0", C="1", X="1", Y="0")
        for cond, want in [("a or b and not c", True), ("(a or b) and not c", False), ("1 of sel_*", True), ("all of sel_*", False), ("1 of them", True),
                           ("all of them", False), ("not b", True), (["b", "c"], True)]:
            self.assertEqual(rule({**det, "condition": cond})["match"](e), want, cond)

    def test_keywords_and_list_of_maps(self):
        self.assertTrue(rule({"k": ["mimikatz", "sekurlsa"], "condition": "k"})["match"](ev(1, CommandLine="x sekurlsa::logonpasswords")))
        self.assertTrue(rule({"s": [{"A": "1"}, {"B": "2"}], "condition": "s"})["match"](ev(1, B="2")))

    def test_security_4688_fields_map_to_sigma_process_names(self):
        r = rule({"s": {"Image|endswith": "\\vssadmin.exe"}, "condition": "s"}, {"product": "windows", "category": "process_creation"})
        e = ev(4688, NewProcessName="C:\\Windows\\System32\\vssadmin.exe", CommandLine="vssadmin delete shadows")
        self.assertTrue(r["match"](e))
        self.assertIn(("Security", (4688,)), r["scope"])

    def test_unsupported_features_are_refused_not_approximated(self):
        for det, ls in [({"s": {"A": "1"}, "condition": "s | count() > 5"}, None), ({"s": {"A|base64": "x"}, "condition": "s"}, None),
                        ({"s": {"A": "1"}, "condition": "s", "timeframe": "5m"}, None), ({"s": {"A": "1"}, "condition": "s and t"}, None),
                        ({"s": {"A": "1"}, "condition": "s"}, {"product": "windows", "service": "no-such-service"})]:
            with self.assertRaises(S.Unsupported, msg=det):
                rule(det, ls)
        with self.assertRaises(LookupError):
            rule({"s": {"A": "1"}, "condition": "s"}, {"product": "linux"})

    def test_shipped_baseline_compiles_completely(self):
        lr = S.load_rules([("argus", S.BASELINE_DIR)])
        self.assertEqual((len(lr["rules"]), lr["refused"], lr["not_applicable"]), (8, [], 0))
        self.assertTrue(all(r["id"] and r["attack"] for r in lr["rules"]))


def sigma_log():
    """Synthetic EVTX: one scheduled-task creation, two RC4 service tickets (one for a machine account: filtered), one encoded PowerShell process
    (Sysmon 1) and a benign process; ground truth: exactly three baseline rules match, on known records."""
    e = _tw._ev
    return W.build_evtx([
        e(200, 4698, SEC, "Security", 10, [("TaskName", "\\Updater"), ("SubjectUserName", "bob")]),
        e(201, 4769, SEC, "Security", 20, [("ServiceName", "svc_sql"), ("TicketEncryptionType", "0x17"), ("TargetUserName", "bob@CORP")]),
        e(202, 4769, SEC, "Security", 21, [("ServiceName", "WS-01$"), ("TicketEncryptionType", "0x17")]),
        e(203, 1, "Microsoft-Windows-Sysmon", SYSMON, 30, [("Image", "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"),
                                                           ("CommandLine", "powershell.exe -NoP -enc SQBFAFgA"), ("ParentImage", "C:\\Windows\\explorer.exe")]),
        e(204, 1, "Microsoft-Windows-Sysmon", SYSMON, 31, [("Image", "C:\\Windows\\System32\\notepad.exe"), ("CommandLine", "notepad.exe a.txt")]),
    ])


class Engine(_ti.Investigate):
    def _go(self, blob, env=None):
        with mock.patch.dict(os.environ, env or {}):
            self.start()
            evid = self.upload(blob, "log.evtx")
            r = self.investigate(evid)
            self.assertEqual(r.status_code, 202, r.text)
            rid = r.json()["id"]
            done = self.runner().run_request(rid)
            ts = self.tasks_of(rid)
        self.assertEqual(done["status"], "completed", {n: (t["state"], t.get("error_code")) for n, t in ts.items() if t["state"] not in ("completed", "cancelled")})
        rep = self.call("GET", f"/v1/engine/requests/{rid}/report", "alice").json()
        self.assertTrue(verify_report(rep))
        return ts["e0.windows"]["result"]["result"], rep

    def test_baseline_rules_match_exactly_the_constructed_events(self):
        r, rep = self._go(sigma_log())
        sig = {f["data"]["sigma_title"]: f for f in r["items"] if f["kind"] == "finding" and f["data"].get("rule") == "sigma"}
        self.assertEqual(set(sig), {"Scheduled task created (Security 4698)", "Kerberos service ticket requested with RC4 encryption (Security 4769)",
                                    "PowerShell started with an encoded command"})
        self.assertEqual(sig["Kerberos service ticket requested with RC4 encryption (Security 4769)"]["data"]["records"], [201])   # the machine account is filtered
        self.assertEqual(sig["PowerShell started with an encoded command"]["data"]["records"], [203])
        self.assertEqual(sig["PowerShell started with an encoded command"]["basis"][0]["locator"], "record 203")
        self.assertIn("T1059.001", sig["PowerShell started with an encoded command"]["data"]["attack"])
        self.assertEqual((sig["Scheduled task created (Security 4698)"]["severity"], sig["Scheduled task created (Security 4698)"]["confidence"]), ("low", 0.6))
        summ = next(o for o in r["items"] if o["kind"] == "observation" and o["data"].get("rule") == "sigma_summary")
        self.assertEqual((summ["data"]["rules_evaluated"], summ["data"]["rules_refused"]), (8, 0))
        self.assertEqual(summ["data"]["sources"][0]["source"], "argus")
        self.assertIn("sigma.match", {e["kind"] for e in rep["timeline"]})
        self.assertTrue(all(f["basis"] for f in rep["findings"]))

    def test_operator_rules_are_evaluated_and_unsupported_ones_refused_and_reported(self):
        with tempfile.TemporaryDirectory() as d:
            Path(d, "notepad.yml").write_text("title: Notepad opened a text file\nid: 11111111-2222-3333-4444-555555555555\nstatus: stable\nlevel: high\n"
                                              "logsource: {product: windows, category: process_creation}\n"
                                              "detection:\n  sel:\n    Image|endswith: '\\notepad.exe'\n    CommandLine|endswith: '.txt'\n  condition: sel\n")
            Path(d, "agg.yml").write_text("title: Aggregation\nlogsource: {product: windows, service: security}\n"
                                          "detection:\n  sel: {EventID: 4625}\n  condition: sel | count() > 10\n")
            Path(d, "linux.yml").write_text("title: Linux\nlogsource: {product: linux}\ndetection:\n  sel: {a: b}\n  condition: sel\n")
            r, rep = self._go(sigma_log(), env={"ARGUS_SIGMA_RULES": d})
        op = [f for f in r["items"] if f["kind"] == "finding" and f["data"].get("source", "").startswith("operator:")]
        self.assertEqual([(f["data"]["sigma_title"], f["data"]["records"], f["severity"], f["confidence"]) for f in op], [("Notepad opened a text file", [204], "high", 0.7)])
        summ = next(o for o in r["items"] if o["kind"] == "observation" and o["data"].get("rule") == "sigma_summary")
        self.assertEqual((summ["data"]["rules_evaluated"], summ["data"]["rules_refused"], summ["data"]["rules_not_applicable"]), (9, 1, 1))
        self.assertEqual({s["source"] for s in summ["data"]["sources"]}, {"argus", "operator"})
        self.assertTrue(any("were NOT evaluated" in w for w in r["warnings"]))

    def test_existing_windows_fixture_gains_no_sigma_findings(self):
        """The Phase 23 EVTX fixture (4625/4624/7045/1102/4720) matches no baseline rule: Sigma adds evidence, it does not re-label known events."""
        r, rep = self._go(_tw.evtx_bytes())
        self.assertFalse([f for f in r["items"] if f["kind"] == "finding" and f["data"].get("rule") == "sigma"])


for _n in dir(_ti.Investigate):                       # run only this module's tests here; the inherited ones run in their own module
    if _n.startswith("test_") and _n not in Engine.__dict__:
        setattr(Engine, _n, None)

if __name__ == "__main__":
    unittest.main()
