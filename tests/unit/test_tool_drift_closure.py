"""Rule 3 closure: a detected tool-version drift is RECORDED (capabilities/tool_probe.json, bound to evidence.json by sha256) and `generate` then lowers
exactly the affected capabilities to `unverified`, so the registry that is released and served by the API cannot say `tested` for a capability whose tools
changed. Environment probing stays in `record-probe` / `check --probe-tools` (never in generate, the loader or the API). All tests work on a scratch copy of
capabilities/ with injected observations; nothing is executed, nothing committed is written."""
import contextlib
import copy
import importlib.util
import io
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests"))
import support  # noqa: E402,F401

from argus_core.analysis import capabilities, capgen  # noqa: E402

CAP = ROOT / "capabilities"


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


REG = load(ROOT / "scripts" / "capability_registry.py", "argus_capreg_drift")
X, Q, M, F, P = ("metadata.exiftool.extract", "structure.qpdf.json", "disk.sleuthkit_mmls.mbr_table", "disk.sleuthkit.fls_listing",
                 "disk.sleuthkit_fls_partition.listing")
ALL = {X, Q, M, F, P}
IMPACT = {"exiftool": {X}, "qpdf": {Q}, "fls": {F, P}, "mmls": {M, P}, "mke2fs": {F, P, M}, "debugfs": {F, P, M}}


class Scratch(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="argus-drift-"))
        self.d = self.tmp / "capabilities"
        shutil.copytree(CAP, self.d)
        self.recorded = {t: dict(v) for t, v in json.loads((self.d / "evidence.json").read_text())["environment"]["observed_tool_versions"].items()}

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_main(self, *argv, observe=None):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = REG.main(["--root", str(ROOT), "--dir", str(self.d), *argv], observe=observe)
        return rc, out.getvalue(), err.getvalue()

    def env(self, **changes):
        cur = copy.deepcopy(self.recorded)
        for t, v in changes.items():
            if v is None:
                cur.pop(t, None)
            else:
                cur[t] = v if isinstance(v, dict) else {"version": v}
        return cur

    def record_and_generate(self, cur):
        rc, _, err = self.run_main("record-probe", observe=lambda: cur)
        self.assertEqual(rc, 0, err)
        rc, _, err = self.run_main("generate")
        self.assertEqual(rc, 0, err)

    def statuses(self):
        reg = json.loads((self.d / "registry.json").read_text())
        return {cid: c["status"] for cid, c in reg["capabilities"].items()}

    def snap(self, *names):
        return {n: (self.d / n).read_bytes() for n in names}

    def lowered(self):
        return {c for c, s in self.statuses().items() if s == "unverified"}


class Baseline(Scratch):
    def test_the_shipped_registry_is_consistent_with_its_probe_record_and_nothing_is_lowered(self):
        self.assertEqual(self.run_main("check", "--strict")[0], 0)
        self.assertEqual(self.statuses(), {c: "tested" for c in ALL})
        rec = json.loads((self.d / "tool_probe.json").read_text())
        self.assertEqual(rec["affected"], {})
        self.assertEqual(rec["evidence_sha256"], capgen.sha256_text((self.d / "evidence.json").read_text()))
        self.assertEqual(json.loads((self.d / "registry.json").read_text())["tool_probe_sha256"], capgen.sha256_text((self.d / "tool_probe.json").read_text()))


class ExactInvalidation(Scratch):
    def test_each_tools_version_change_lowers_exactly_its_capabilities(self):
        for tool, hit in IMPACT.items():
            with self.subTest(tool=tool):
                self.setUp() if tool != "exiftool" else None
                self.record_and_generate(self.env(**{tool: "99.0"}))
                self.assertEqual(self.lowered(), hit)
                self.assertEqual({c for c, s in self.statuses().items() if s == "tested"}, ALL - hit)
                reg = json.loads((self.d / "registry.json").read_text())["capabilities"]
                for cid in hit:
                    codes = [r["code"] for r in reg[cid]["reasons"]]
                    self.assertIn("tool_drift", codes)
                    self.assertEqual(set(reg[cid]["tool_drift"]), {tool} | set())
                    self.assertEqual(reg[cid]["tool_drift"][tool]["state"], "version_mismatch")
                    self.assertEqual(reg[cid]["derived_status"], "tested", "the evidence-derived status is kept; only the exposed status is lowered")
                for cid in ALL - hit:
                    self.assertEqual(reg[cid]["tool_drift"], {})
                    self.assertNotIn("tool_drift", [r["code"] for r in reg[cid]["reasons"]])
                # the release check agrees with the artifact in this environment
                rc, out, err = self.run_main("check", "--probe-tools", observe=lambda t=tool: self.env(**{t: "99.0"}))
                self.assertEqual(rc, 0, err)
                self.assertIn("UNVERIFIED by recorded tool drift", out)

    def test_an_unrelated_or_untracked_tool_changes_nothing(self):
        cur = self.env(perl={"version": "5.99"}, unshare={"version": "9"}, bash={"version": "1"})
        self.record_and_generate(cur)
        self.assertEqual(self.lowered(), set())
        self.assertEqual(json.loads((self.d / "tool_probe.json").read_text())["affected"], {})


class FailClosed(Scratch):
    def test_missing_failed_unparseable_and_unrecorded_baselines_are_all_recorded_and_lowered(self):
        cases = {
            "missing_executable": ({"qpdf": {"version": None, "reason": "tool not found"}}, {Q}, None),
            "unparseable_version": ({"mmls": {"version": None, "reason": "version not detected: odd output"}}, {M, P}, None),
            "probe_failed": ({"exiftool": {"version": None, "reason": "probe failed (timeout)"}}, {X}, None),
            "baseline_missing": ({}, {F, P, M}, "debugfs"),
        }
        for state, (changes, hit, drop_baseline) in cases.items():
            with self.subTest(state=state):
                self.setUp()
                if drop_baseline:
                    ev = json.loads((self.d / "evidence.json").read_text())
                    ev["environment"]["observed_tool_versions"].pop(drop_baseline)
                    (self.d / "evidence.json").write_text(capgen.evidence_text(ev))
                self.record_and_generate(self.env(**changes))
                self.assertEqual(self.lowered(), hit)
                rec = json.loads((self.d / "tool_probe.json").read_text())["affected"]
                self.assertEqual(set(rec), hit)
                self.assertEqual({r["state"] for tools in rec.values() for r in tools.values()}, {state})

    def test_a_tool_the_probe_did_not_report_is_a_probe_failure_not_unchanged(self):
        self.record_and_generate(self.env(fls=None))
        self.assertEqual(self.lowered(), {F, P})
        self.assertEqual({r["state"] for r in json.loads((self.d / "tool_probe.json").read_text())["affected"][F].values()}, {"probe_failed"})

    def test_a_probe_that_cannot_run_records_nothing(self):
        before = self.snap("tool_probe.json", "evidence.json", "registry.json")

        def boom():
            raise OSError("no tools")
        rc, _, err = self.run_main("record-probe", observe=boom)
        self.assertEqual(rc, 1)
        self.assertIn("nothing was recorded", err)
        self.assertEqual(self.snap("tool_probe.json", "evidence.json", "registry.json"), before)

    def test_a_missing_probe_record_fails_generate_and_check_closed(self):
        (self.d / "tool_probe.json").unlink()
        for cmd in ("generate", "check"):
            rc, _, err = self.run_main(cmd)
            self.assertEqual(rc, 1, cmd)
            self.assertIn("record-probe", err)


class Workflow(Scratch):
    def test_generate_alone_never_clears_or_hides_recorded_drift(self):
        cur = self.env(fls="4.15.0")
        self.record_and_generate(cur)
        before = self.snap("registry.json", "registry.sha256", "evidence.json", "tool_probe.json")
        for _ in range(2):
            self.assertEqual(self.run_main("generate", observe=lambda: self.fail("generate must not probe"))[0], 0)
        self.assertEqual(self.snap("registry.json", "registry.sha256", "evidence.json", "tool_probe.json"), before)
        self.assertEqual(self.lowered(), {F, P})

    def test_deleting_the_drift_from_the_record_by_hand_is_caught_by_the_registry_binding(self):
        self.record_and_generate(self.env(qpdf="12.0"))
        rec = json.loads((self.d / "tool_probe.json").read_text())
        rec["affected"] = {}
        (self.d / "tool_probe.json").write_text(capgen.probe_text(rec))
        rc, _, err = self.run_main("check")
        self.assertEqual(rc, 1)
        self.assertIn("registry.json is not what the generator derives", err)

    def test_a_record_made_for_other_evidence_cannot_be_used_to_generate(self):
        self.record_and_generate(self.env(qpdf="12.0"))
        ev = json.loads((self.d / "evidence.json").read_text())
        ev["environment"]["observed_tool_versions"]["qpdf"] = {"version": "12.0"}
        (self.d / "evidence.json").write_text(capgen.evidence_text(ev))
        before = self.snap("registry.json")
        rc, _, err = self.run_main("generate")
        self.assertEqual(rc, 1)
        self.assertIn("different evidence.json", err)
        self.assertEqual(self.snap("registry.json"), before, "a refused generate leaves the registry untouched")
        self.assertEqual(self.run_main("check")[0], 1)

    def test_status_is_restored_only_by_new_evidence_then_record_probe_then_generate(self):
        cur = self.env(mke2fs="1.48.0")
        self.record_and_generate(cur)
        self.assertEqual(self.lowered(), {F, P, M})
        # re-recording the probe with the same evidence changes nothing: the evidence baseline still records the old version
        self.assertEqual(self.run_main("record-probe", observe=lambda: cur)[0], 0)
        self.assertEqual(self.run_main("generate")[0], 0)
        self.assertEqual(self.lowered(), {F, P, M})
        # the documented workflow: tests rerun -> evidence.json records the new version
        ev = json.loads((self.d / "evidence.json").read_text())
        ev["environment"]["observed_tool_versions"]["mke2fs"] = {"version": "1.48.0"}
        (self.d / "evidence.json").write_text(capgen.evidence_text(ev))
        self.assertEqual(self.run_main("generate")[0], 1)
        self.assertEqual(self.run_main("record-probe", observe=lambda: cur)[0], 0)
        self.assertEqual(self.run_main("generate")[0], 0)
        self.assertEqual(self.statuses(), {c: "tested" for c in ALL})
        rc, _, err = self.run_main("check", "--strict", "--probe-tools", observe=lambda: cur)
        self.assertEqual(rc, 0, err)

    def test_record_probe_never_rewrites_the_baseline_evidence_or_provenance(self):
        before = self.snap("evidence.json", "provenance.json", "evidence_map.json", "tools.json")
        self.assertEqual(self.run_main("record-probe", observe=lambda: self.env(fls="4.15.0"))[0], 0)
        self.assertEqual(self.snap("evidence.json", "provenance.json", "evidence_map.json", "tools.json"), before)

    def test_generation_is_deterministic_with_and_without_drift(self):
        self.record_and_generate(self.env(fls="4.15.0"))
        a = self.snap("registry.json", "registry.sha256")
        self.assertEqual(self.run_main("generate")[0], 0)
        self.assertEqual(self.snap("registry.json", "registry.sha256"), a)


class ReleaseConsistency(Scratch):
    def test_unrecorded_drift_is_caught_by_the_release_check_in_either_direction(self):
        # artifact says tested (clean record) but the environment drifted: the release check must fail naming the capabilities
        rc, _, err = self.run_main("check", "--probe-tools", observe=lambda: self.env(qpdf="12.0"))
        self.assertEqual(rc, 1)
        self.assertIn("AFFECTED " + Q, err)
        self.assertIn("drift not recorded for: " + Q, err)
        self.assertEqual(self.run_main("check", observe=lambda: self.fail("a plain check never probes"))[0], 0)
        # artifact says unverified (drift recorded) but the tool is back at the recorded version: also a disagreement, never silently accepted
        self.record_and_generate(self.env(qpdf="12.0"))
        rc, _, err = self.run_main("check", "--probe-tools", observe=lambda: self.env())
        self.assertEqual(rc, 1)
        self.assertIn("recorded drift no longer observed for: " + Q, err)

    def test_the_exposed_status_equals_the_registry_and_the_loader_never_probes(self):
        self.record_and_generate(self.env(exiftool="14.0"))
        with mock.patch("shutil.which", side_effect=AssertionError("the loader must not look for tools")), \
                mock.patch("subprocess.run", side_effect=AssertionError("the loader must not run tools")):
            view = capabilities.load(self.d)
        self.assertEqual(view.state, "available", view.problems)
        exposed = {c["capability"]: c["status"] for c in view.capabilities}
        self.assertEqual(exposed, self.statuses())
        self.assertEqual({c for c, s in exposed.items() if s == "unverified"}, {X})
        reasons = {c["capability"]: [r["code"] for r in c["reasons"]] for c in view.capabilities}
        self.assertIn("tool_drift", reasons[X])

    def test_the_shipped_files_agree(self):
        reg = json.loads((CAP / "registry.json").read_text())
        rec = json.loads((CAP / "tool_probe.json").read_text())
        self.assertEqual({c for c, v in reg["capabilities"].items() if v["tool_drift"]}, set(rec["affected"]))
        for cid, v in reg["capabilities"].items():
            if v["tool_drift"]:
                self.assertEqual(v["status"], "unverified", cid)


class Validation(unittest.TestCase):
    EV = capgen.sha256_text("x")
    EVMAP = json.loads((CAP / "evidence_map.json").read_text())

    def ok(self, affected):
        return {"schema": 1, "evidence_sha256": self.EV, "affected": affected}

    def test_rejections(self):
        v = lambda rec: capgen.validate_probe_record(rec, self.EV, self.EVMAP)  # noqa: E731
        self.assertEqual(v(self.ok({})), [])
        self.assertEqual(v(self.ok({Q: {"qpdf": {"state": "version_mismatch"}}})), [])
        self.assertTrue(v({"schema": 2, "affected": {}}))
        self.assertTrue(v(self.ok({"no.such.cap": {"qpdf": {"state": "version_mismatch"}}})))
        self.assertTrue(v(self.ok({Q: {"fls": {"state": "version_mismatch"}}})), "a tool the capability does not use")
        self.assertTrue(v(self.ok({Q: {"qpdf": {"state": "ok"}}})), "`ok` is not drift")
        self.assertTrue(v(self.ok({Q: {}})))
        self.assertTrue(capgen.validate_probe_record({**self.ok({}), "evidence_sha256": "0" * 64}, self.EV, self.EVMAP))

    def test_drift_never_raises_or_masks_a_status(self):
        # a failed / unsupported capability is not "lowered" to unverified by drift (it is already not verified)
        evmap = copy.deepcopy(self.EVMAP)
        ev = json.loads((CAP / "evidence.json").read_text())
        ev["results"][next(iter(ev["results"]))]["outcome"] = "failed"
        fx = json.loads((CAP / "fixtures.json").read_text())
        comps = capgen.all_components(evmap, fx, ROOT, json.loads((CAP / "dependencies.json").read_text()))
        probe = {"schema": 1, "evidence_sha256": "e", "affected": {c: {t: {"state": "version_mismatch", "detail": "d"} for t in evmap["capabilities"][c]["observed_tools"]}
                                                                  for c in evmap["capabilities"]}}
        reg = capgen.build_registry(evmap, fx, capgen.evidence_text(ev), ev, comps, probe, capgen.probe_text(probe))
        self.assertEqual({s["status"] for s in reg["capabilities"].values()} - {"failed", "unverified"}, set())
        self.assertTrue(any(s["status"] == "failed" for s in reg["capabilities"].values()))


class EvidenceRunnerKeepsTheBaseline(unittest.TestCase):
    def test_a_failing_rerun_never_overwrites_evidence_or_provenance(self):
        rct = load(ROOT / "scripts" / "run_capability_tests.py", "argus_rct_baseline")
        tmp = Path(tempfile.mkdtemp(prefix="argus-rct-"))
        try:
            shutil.copytree(CAP, tmp / "capabilities")
            before = {p.name: p.read_bytes() for p in (tmp / "capabilities").iterdir()}
            ids = sorted({t["id"] for c in json.loads((CAP / "evidence_map.json").read_text())["capabilities"].values() for t in c["tests"]})

            def fake(tid, root):
                return {"outcome": "failed" if tid == ids[0] else "passed", "detail": "", "seconds": 0}
            with mock.patch.object(rct, "ROOT", tmp), mock.patch.object(rct, "run_one", fake), \
                    mock.patch.object(rct, "source_state", return_value={"tree_clean_at_start": True, "dirty_paths": [], "source_commit": "x"}), \
                    mock.patch.object(rct.capgen, "all_components", return_value={}), mock.patch.object(rct.capgen, "validate_inputs", return_value=[]), contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()) as err:
                rc = rct.main(["run_capability_tests.py"])
            self.assertEqual(rc, 1)
            self.assertIn("were NOT written", err.getvalue())
            self.assertEqual({p.name: p.read_bytes() for p in (tmp / "capabilities").iterdir()}, before)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class CoverageBoundary(unittest.TestCase):
    """What Rule 3 is NOT enforced for, asserted so the documentation cannot drift from the implementation."""

    def test_only_the_listed_executables_can_invalidate_anything(self):
        tools = json.loads((CAP / "tools.json").read_text())["tools"]
        evmap = json.loads((CAP / "evidence_map.json").read_text())
        self.assertEqual(set(tools), {"exiftool", "qpdf", "fls", "mmls", "mke2fs", "debugfs"})
        self.assertEqual({t for c in evmap["capabilities"].values() for t in c["observed_tools"]}, set(tools))
        ev = json.loads((CAP / "evidence.json").read_text())
        for untracked in ("perl", "unshare", "true"):
            self.assertNotIn(untracked, tools)
            res = REG.probe_tools(evmap, {"tools": tools}, ev, {**{t: dict(v) for t, v in ev["environment"]["observed_tool_versions"].items()}, untracked: {"version": "changed"}})
            self.assertEqual(res["affected"], [], untracked)

    def test_the_model_has_no_plugin_concept_and_the_docs_say_so(self):
        spec = (ROOT / "docs/spec/CAPABILITY_REGISTRY.md").read_text()
        self.assertIn("plugin", spec.lower())
        for needle in ("perl", "unshare", "not detected", "record-probe"):
            self.assertIn(needle, spec)
        files = [p for p in (CAP / "tools.json", CAP / "evidence_map.json") if "plugin" in p.read_text().lower()]
        self.assertEqual(files, [], "no tracked entity is a plugin: coverage of plugins must not be implied by the data files")


class NoProbingAtRuntime(unittest.TestCase):
    def test_runtime_modules_know_nothing_of_the_probe(self):
        runtime = [ROOT / "packages/core/argus_core/analysis/capabilities.py", *(ROOT / "services").rglob("*.py"), *(ROOT / "packages/core/argus_core/sandbox").rglob("*.py")]
        offenders = [f"{f.relative_to(ROOT)}: {n}" for f in runtime for n in ("tool_probe", "record-probe", "record_probe", "probe_record") if n in f.read_text()]
        self.assertEqual(offenders, [])


if __name__ == "__main__":
    unittest.main()
