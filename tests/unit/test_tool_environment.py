"""Tool environment manifest + the real probe. REAL: the probe executes real binaries (python3, qpdf if installed). Nothing is installed or downloaded."""
import importlib
import json
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import check_tool_environment as C  # noqa: E402

M = json.loads(C.MANIFEST.read_text())


class Manifest(unittest.TestCase):
    def test_every_tool_has_the_required_fields_and_unique_id(self):
        ids = [t["id"] for t in M["tools"]]
        self.assertEqual(len(ids), len(set(ids)))
        for t in M["tools"]:
            for k in ("id", "binary", "version_cmd", "scope", "license", "license_status", "argus_status", "source", "capabilities"):
                self.assertIn(k, t, t["id"])
            self.assertIn(t["license_status"], ("verified", "open", "rejected"))
            self.assertIn(t["argus_status"], ("integrated", "planned", "test-only", "adapter-only"))

    def test_integrated_tools_are_pinned_and_licence_verified_planned_ones_are_not_claimed(self):
        for t in M["tools"]:
            if t["argus_status"] == "integrated":
                self.assertTrue(t["pinned_version"], t["id"])
                self.assertEqual(t["license_status"], "verified", t["id"])
            if t["argus_status"] == "adapter-only":            # an adapter exists, but the tool is optional/operator-installed and its licence is not cleared for redistribution
                self.assertEqual(t["license_status"], "open", t["id"])
                self.assertTrue(t["note"], t["id"])
            if t["argus_status"] == "planned":
                self.assertEqual(t["license_status"], "open", f"{t['id']}: an unreviewed tool must stay OPEN")
                self.assertTrue(t["scope"] == "container")

    def test_source_checksums_are_real_looking_where_given(self):
        for t in M["tools"]:
            if t["sha256"]:
                self.assertRegex(t["sha256"], r"^[0-9a-f]{64}$")

    def test_licence_matrix_mentions_every_integrated_tool(self):
        text = (ROOT / "docs" / "LICENSE_MATRIX.md").read_text().lower()
        for t in M["tools"]:
            if t["argus_status"] == "integrated":
                self.assertIn(t["id"].replace("sleuthkit", "sleuth kit"), text)

    def test_in_process_parsers_exist(self):
        for p in M["in_process_parsers"]:
            importlib.import_module(p["module"])


class Probe(unittest.TestCase):
    def run_manifest(self, tools, *extra):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            json.dump({"tools": tools}, f)
        p = subprocess.run([sys.executable, str(ROOT / "scripts" / "check_tool_environment.py"), "--manifest", f.name, "--json", *extra], capture_output=True, text=True)
        Path(f.name).unlink()
        return p

    def tool(self, **kw):
        return {"id": "t", "binary": "python3", "version_cmd": ["--version"], "pinned_version": None, "scope": "host", "license_status": "open", "argus_status": "planned", **kw}

    def test_present_missing_and_mismatch_are_distinguished_by_really_running_the_binary(self):
        v = ".".join(map(str, sys.version_info[:2]))
        rows = json.loads(self.run_manifest([self.tool(id="ok", pinned_version=v), self.tool(id="bad", pinned_version="0.0.1"),
                                             self.tool(id="gone", binary="no-such-binary-xyz")]).stdout)
        self.assertEqual({r["id"]: r["status"] for r in rows}, {"ok": "present", "bad": "version_mismatch", "gone": "missing"})

    def test_require_fails_for_anything_not_present(self):
        p = self.run_manifest([self.tool(id="gone", binary="no-such-binary-xyz")], "--require", "gone")
        self.assertEqual(p.returncode, 1)
        self.assertIn("gone", p.stderr)
        self.assertEqual(self.run_manifest([self.tool(id="ok")], "--require", "ok").returncode, 0)
        self.assertEqual(self.run_manifest([self.tool(id="ok")], "--require", "unknown-id").returncode, 1)

    @unittest.skipUnless(shutil.which("qpdf"), "qpdf not installed: NOT run")
    def test_real_qpdf_matches_its_pin(self):
        r = C.probe(next(t for t in M["tools"] if t["id"] == "qpdf"))
        self.assertEqual(r["status"], "present", r)
