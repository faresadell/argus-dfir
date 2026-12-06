"""Signature classifier and investigation planner.
  UNIT    - `classify_head` on literal byte strings (no I/O).
  MOCK    - the planner is given the REAL agent/tool registries of a real service with the tool-availability probe overridden, to see the full plan on a host
            that has no TSK. The DAG it produces is then validated by the REAL orchestrator `plan()` (schemas, conditions, references, cycles)."""
import struct
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "packages" / "core"), str(ROOT / "tests")]
from support_api import make_service  # noqa: E402

from argus_core.engine.classify import classify_head  # noqa: E402
from argus_core.engine.investigate import FLS_SLOTS, MAX_EVIDENCE, plan_investigation  # noqa: E402
from argus_core.engine.orchestrator import plan as engine_plan  # noqa: E402
from argus_core.errors import ValidationError  # noqa: E402


def mbr(entries=((0x83, 2048, 4096),), flag=0, boot=b"\x00" * 446):
    s = bytearray(512)
    s[:446] = boot[:446].ljust(446, b"\x00")
    for i, (t, start, n) in enumerate(entries):
        s[446 + 16 * i: 462 + 16 * i] = bytes([flag, 0, 0, 0, t, 0, 0, 0]) + struct.pack("<II", start, n)
    s[510:512] = b"\x55\xaa"
    return bytes(s)


class Classify(unittest.TestCase):
    def test_pdf(self):
        self.assertEqual(classify_head(b"%PDF-1.7\n...", 100)["evidence_type"], "pdf")
        r = classify_head(b"\x00" * 10 + b"%PDF-1.4", 100)
        self.assertEqual((r["evidence_type"], r["detail"]), ("pdf", "'%PDF-' at offset 10"))
        self.assertEqual(classify_head(b"\x00" * 1100 + b"%PDF-", 2000)["evidence_type"], "unknown")      # the spec allows the header only in the first 1024 bytes

    def test_mbr_and_gpt(self):
        r = classify_head(mbr() + b"\x00" * 1536, 1 << 20)
        self.assertEqual((r["evidence_type"], r["signature"]), ("disk_image", "mbr_partition_table"))
        gpt = mbr(((0xEE, 1, 100),)) + b"EFI PART" + b"\x00" * 1500
        self.assertEqual(classify_head(gpt, 1 << 20)["signature"], "gpt_header")

    def test_signature_alone_is_not_enough_and_filesystems_are_not_disks(self):
        self.assertEqual(classify_head(mbr(entries=()), 4096)["evidence_type"], "unknown")               # 0x55AA but no partition entry at all
        self.assertEqual(classify_head(mbr(entries=((0x83, 2048, 0),)), 4096)["evidence_type"], "unknown")
        self.assertEqual(classify_head(mbr(flag=0x55), 4096)["evidence_type"], "unknown")                 # invalid boot flag
        ntfs = bytearray(mbr(boot=b"\xeb\x52\x90NTFS    " + b"\x00" * 440))
        r = classify_head(bytes(ntfs), 1 << 20)
        self.assertEqual((r["evidence_type"], r["signature"]), ("unknown", "filesystem_boot_sector"))

    def test_nothing_recognisable_is_unknown_and_never_raises(self):
        for h, n in ((b"", 0), (b"\x00" * 10, 10), (b"hello world", 11), (bytes(range(256)) * 8, 2048)):
            self.assertEqual(classify_head(h, n)["evidence_type"], "unknown")
        self.assertEqual(classify_head(b"EFI PART", 8)["evidence_type"], "unknown")                      # too short to be a GPT at LBA 1


class Planner(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.svc = make_service(Path(tempfile.mkdtemp(prefix="argus-plan-")))
        cls.agents, cls.tools = cls.svc.engine_registries()

    def full(self, ev=("E1",), **over):
        """MOCK: every tool probe reports available."""
        real = self.tools.status
        self.tools.status = lambda tid: {"status": "available", "detail": "mock"} if tid.startswith(("analysis.", "graph.")) else real(tid)
        self.addCleanup(setattr, self.tools, "status", real)
        return plan_investigation(list(ev), agents=self.agents, tools=self.tools)

    def test_full_plan_has_the_true_dependency_order(self):
        req, plan = self.full()
        by = {t["node"]: t for t in req["tasks"]}
        self.assertEqual([n for n in by if n.startswith("e0.")], ["e0.verify", "e0.describe", "e0.classify", "e0.pdf", "e0.pdfgraph", "e0.timeline", "e0.pcap", "e0.browser", "e0.extfs", "e0.malware"] + (["e0.tshark"] if shutil.which("tshark") else []) + (["e0.memory"] if os.environ.get("ARGUS_VOL3_DIR") else []) + ["e0.windows", "e0.authlog", "e0.cloud", "e0.email", "e0.netlog", "e0.docmeta", "e0.mmls", "e0.graph", "e0.partitions"]
                         + [f"e0.fls{k}" for k in range(FLS_SLOTS)])
        self.assertEqual(by["e0.pdfgraph"]["depends_on"], ["e0.pdf"])
        self.assertEqual(by["e0.timeline"]["depends_on"], ["e0.pdfgraph"])
        self.assertEqual(by["e0.timeline"]["tools"], ["graph.timestamps"])
        self.assertEqual(by["e0.classify"]["depends_on"], ["e0.verify"])
        self.assertEqual(by["e0.classify"]["condition"], {"node": "e0.verify", "path": "/output/result", "equals": "match"})
        self.assertEqual((by["e0.mmls"]["depends_on"], by["e0.graph"]["depends_on"], by["e0.partitions"]["depends_on"]),
                         (["e0.classify"], ["e0.mmls"], ["e0.graph"]))
        self.assertEqual(by["e0.mmls"]["condition"]["equals"], "disk_image")
        self.assertEqual(by["e0.pdf"]["condition"]["equals"], "pdf")
        self.assertEqual(by["e0.partitions"]["input_refs"], {"graph_run_id": {"node": "e0.graph", "path": "/output/run_id"}})
        self.assertEqual(by["e0.fls2"]["input_refs"]["partition_artifact_id"]["path"], "/output/partitions/2/artifact_id")
        self.assertEqual(by["e0.fls2"]["condition"], {"node": "e0.partitions", "path": "/output/partitions/2/artifact_id", "exists": True})
        self.assertEqual([u["capability"] for u in plan["unplanned"]], ([] if shutil.which("tshark") else ["network.pcap.dissect"]) + ([] if os.environ.get("ARGUS_VOL3_DIR") else ["memory.analyze"]))      # only the optional external-tool capabilities may be unplanned, and only while their tool is absent
        self.assertNotIn("e0.mmls", by["e0.describe"].get("depends_on", []))

    def test_a_maximum_size_request_fits_the_task_limit(self):
        from argus_core.engine.contracts import MAX_TASKS_PER_REQUEST
        req, _ = self.full(ev=tuple(f"E{i}" for i in range(MAX_EVIDENCE)))
        self.assertLessEqual(len(req["tasks"]), MAX_TASKS_PER_REQUEST)

    def test_the_planned_request_is_valid_for_the_real_orchestrator(self):
        req, _ = self.full(ev=("E1", "E2"))
        params, tasks = engine_plan(req, case_id="c", requester_permissions=frozenset(
            {"case.read", "evidence.verify", "evidence.open_for_analysis", "analysis.run", "graph.request", "graph.read"}), agents=self.agents, tools=self.tools)
        self.assertEqual(len(tasks), 2 * (19 + FLS_SLOTS + bool(shutil.which("tshark")) + bool(os.environ.get("ARGUS_VOL3_DIR"))))
        self.assertLessEqual(len(tasks), 64)

    def test_a_requester_without_a_delegated_permission_is_refused_by_the_real_orchestrator(self):
        req, _ = self.full()
        with self.assertRaises(ValidationError):
            engine_plan(req, case_id="c", requester_permissions=frozenset({"case.read"}), agents=self.agents, tools=self.tools)

    def test_unavailable_tools_are_left_out_and_reported_with_the_reason(self):
        req, plan = plan_investigation(["E1"], agents=self.agents, tools=self.tools)      # this host: no TSK, no worker in this service
        caps = {t["capability"] for t in req["tasks"]}
        self.assertTrue({"evidence.verify_integrity", "evidence.classify"} <= caps)
        self.assertFalse(caps & {"disk.partitions.list", "graph.compute", "disk.partition.entries.list"})
        self.assertTrue(plan["unplanned"])
        self.assertTrue(all(u["reason"] for u in plan["unplanned"]))

    def test_bad_evidence_lists_are_refused(self):
        for bad in ([], ["a", "a"], [""], [1], "a", [f"e{i}" for i in range(MAX_EVIDENCE + 1)]):
            with self.assertRaises(ValidationError):
                plan_investigation(bad, agents=self.agents, tools=self.tools)

    def test_without_the_core_capabilities_nothing_is_planned(self):
        from argus_core.engine.agents import AgentRegistry
        with self.assertRaises(ValidationError):
            plan_investigation(["E1"], agents=AgentRegistry(), tools=self.tools)


if __name__ == "__main__":
    unittest.main()


class TaskBudget(unittest.TestCase):
    def test_a_plan_over_the_request_task_limit_is_refused_explicitly(self):
        import argus_core.engine.contracts as C
        p = Planner("test_full_plan_has_the_true_dependency_order")
        p.setUp()
        old = C.MAX_TASKS_PER_REQUEST
        C.MAX_TASKS_PER_REQUEST = 30
        try:
            with self.assertRaises(Exception) as cm:
                p.full(ev=("E1", "E2"))
        finally:
            C.MAX_TASKS_PER_REQUEST = old
        self.assertIn("at most 1 evidence item(s) per request", str(cm.exception))
