"""Investigation Manager review (engine/manager.py) on hand-built report inputs: coverage status, gaps, recommendations tied to findings, pivots
and explanation records. Pure functions: no engine run."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "core"))
from argus_core.engine import manager as M  # noqa: E402

OK = {"state": "completed", "reason": ""}


def row(ev, cls, *spec, verify="completed"):
    a = [{"node": "v", "capability": "evidence.verify_integrity", "state": verify, "reason": "" if verify == "completed" else "integrity_mismatch"},
         {"node": "c", "capability": "evidence.classify", "state": "completed", "reason": ""}]
    for cap, st, why in spec:
        a.append({"node": cap, "capability": cap, "state": st, "reason": why})
    return {"evidence_id": ev, "classification": cls, "analysis": a}


def fnd(fid, rule, ev, **data):
    return {"item_id": fid, "title": rule, "severity": "high", "confidence": 0.8, "basis": [{"evidence_id": ev, "sha256": "a" * 64, "locator": "line 1"}],
            "data": {"rule": rule, **data}, "source": {"node": "e0.x", "task_id": "t1", "agent": "a.agent"}}


SKIP = ("cancelled", "condition_not_met: no")


class Coverage(unittest.TestCase):
    def test_statuses(self):
        rows = [row("E1", "linux_auth_log", ("linux.artifacts.analyze", "completed", ""), ("pdf.triage", *SKIP)),
                row("E2", "evtx", ("windows.artifacts.analyze", "failed", "tool_failed: x"), ("windows.sigma", "completed", "")),
                row("E3", "unknown", ("pdf.triage", *SKIP)),
                row("E4", "archive", ("pdf.triage", *SKIP)),
                row("E5", "pdf", ("pdf.triage", "completed", ""), verify="failed"),
                row("E6", "pcap", ("network.pcap.summarize", "failed", "tool_failed: y"))]
        cov = {c["evidence_id"]: c for c in M.coverage(rows, [fnd("f1", "ssh_failed_burst", "E1"), {"item_id": "i", "basis": [{"evidence_id": "E1"}], "data": {}}])}
        self.assertEqual({k: v["status"] for k, v in cov.items()},
                         {"E1": "analysed", "E2": "partially_analysed", "E3": "not_analysed", "E4": "not_analysed", "E5": "not_analysed", "E6": "not_analysed"})
        self.assertEqual(cov["E1"]["rule_findings"], 1)                      # the rule-less integrity item is not counted
        self.assertEqual(cov["E1"]["not_applicable"], ["pdf.triage"])        # skipped branches are "not applicable", never failures
        self.assertIn("integrity", cov["E5"]["reason"])
        self.assertIn("no specialist analyses 'archive'", cov["E4"]["reason"])


class Recommendations(unittest.TestCase):
    def rec(self, rows, findings, unplaced=0):
        return M.recommendations(M.coverage(rows, findings), findings, unplaced)

    def test_each_recommendation_cites_its_cause(self):
        rows = [row("E1", "linux_auth_log", ("linux.artifacts.analyze", "completed", "")), row("E2", "executable", ("malware.static.analyze", "completed", ""))]
        fs = [fnd("f1", "ssh_success_after_failures", "E1", ip="203.0.113.5"), fnd("f2", "injection_imports", "E2")]
        r = self.rec(rows, fs, unplaced=3)
        kinds = [(x["kind"], x["because_findings"]) for x in r]
        self.assertIn(("collect", ["f1"]), kinds)                             # shell history + persistence
        self.assertEqual(sum(1 for x in r if x["because_findings"] == ["f2"]), 2)   # memory (no memory image) and network (no capture)
        self.assertTrue(any(x["kind"] == "manual_review" and "time zone" in x["text"] for x in r))
        self.assertEqual([x["id"] for x in r], [f"R{i + 1}" for i in range(len(r))])

    def test_satisfied_needs_are_not_recommended(self):
        rows = [row("E1", "linux_auth_log", ("linux.artifacts.analyze", "completed", "")), row("E2", "linux_shell_history", ("linux.artifacts.analyze", "completed", "")),
                row("E3", "executable", ("malware.static.analyze", "completed", "")), row("E4", "memory_image", ("memory.analyze", "completed", "")),
                row("E5", "pcap", ("network.pcap.summarize", "completed", ""))]
        fs = [fnd("f1", "ssh_success_after_failures", "E1"), fnd("f2", "injection_imports", "E3")]
        self.assertEqual(self.rec(rows, fs), [])

    def test_no_findings_no_recommendations_and_failures_get_a_rerun(self):
        self.assertEqual(self.rec([row("E1", "pdf", ("pdf.triage", "completed", ""))], []), [])
        r = self.rec([row("E1", "pcap", ("network.pcap.summarize", "failed", "tool_failed: parser error"))], [])
        self.assertEqual([(x["kind"], x["because_evidence"]) for x in r], [("rerun", ["E1"])])
        self.assertIn("parser error", r[0]["text"])

    def test_log_gap_and_mail_and_identity(self):
        fs = [fnd("a", "cloud_logging_disabled", "E1"), fnd("b", "cloud_mail_forwarding", "E1"), fnd("c", "cloud_password_spray", "E1"), fnd("d", "win_log_cleared", "E2")]
        r = self.rec([row("E1", "cloud_audit_log", ("cloud.audit.analyze", "completed", "")), row("E2", "evtx", ("windows.artifacts.analyze", "completed", ""))], fs)
        texts = {tuple(x["because_findings"]): x["text"] for x in r}
        self.assertIn("independent copy", texts[("a", "d")])
        self.assertIn("MailItemsAccessed", texts[("b",)])
        self.assertIn("identity provider", texts[("c",)])


class Pivots(unittest.TestCase):
    def test_values_shared_across_two_evidence_items_only(self):
        fs = [fnd("f1", "ssh_failed_burst", "E1", ip="203.0.113.50"), fnd("f2", "cloud_password_spray", "E2", ip="203.0.113.50"),
              fnd("f3", "x", "E1", sha256="AB" * 32), fnd("f4", "y", "E3", sha256="ab" * 32), fnd("f5", "z", "E1", ip="198.51.100.1"),
              fnd("f6", "w", "E1", ip="198.51.100.1")]
        p = {(x["kind"], x["value"]): x for x in M.pivots(fs)}
        self.assertEqual(sorted(p), [("ip", "203.0.113.50"), ("sha256", "ab" * 32)])     # hashes compared case-insensitively; one-item values are not pivots
        self.assertEqual(p[("ip", "203.0.113.50")]["evidence_ids"], ["E1", "E2"])
        self.assertIn("not established", p[("ip", "203.0.113.50")]["meaning"])


class Explanation(unittest.TestCase):
    def test_record_carries_rule_agent_tools_and_evidence(self):
        f = fnd("f1", "ssh_failed_burst", "E1", ip="x")
        e = M.explanation(f, f["source"], {"e0.x": [{"tool": "linux.auth_log", "version": "1.0.0"}]}, "confirmed")
        self.assertEqual((e["method"], e["catalogued"], e["rule_entry"]["nature"]), ("deterministic_rule", True, "pattern"))
        self.assertEqual(e["tools"], [{"tool": "linux.auth_log", "version": "1.0.0"}])
        self.assertEqual(e["evidence"], [{"evidence_id": "E1", "sha256": "a" * 64, "locator": "line 1"}])
        self.assertEqual((e["produced_by"]["agent"], e["review_status"]), ("a.agent", "confirmed"))
        self.assertIn("not a measured probability", e["severity_basis"])

    def test_rule_less_and_uncatalogued_are_said_plainly(self):
        f = {"item_id": "i", "basis": [], "data": {}, "source": {"agent": "evidence.agent", "node": "e0.verify"}}
        e = M.explanation(f, f["source"], {}, "unreviewed")
        self.assertEqual((e["method"], e["catalogued"]), ("deterministic_check", False))
        self.assertIn("without a rule id", e["rule_entry"]["note"])
        f["data"]["rule"] = "not_in_catalog"
        self.assertIn("no catalog entry", M.explanation(f, f["source"], {}, "unreviewed")["rule_entry"]["note"])


if __name__ == "__main__":
    unittest.main()
