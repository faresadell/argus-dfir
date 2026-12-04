"""Rule 3 (original contract): "Any tool or plugin version change resets affected records to `unverified` until tests re-run."

Implemented at the BUILD/RELEASE boundary only: `capability_registry.py check --probe-tools` compares the tool versions installed on the machine running the
check with the versions the evidence run recorded, for exactly the tools each capability lists (`observed_tools`, roles in tools.json). These tests assert
the EXACT affected and unaffected capability sets for every tool and every failure kind. They use injected observations / patched probes and scratch copies
of capabilities/ (never the committed files), and execute no mapped test."""
import contextlib
import copy
import importlib.util
import io
import json
import shutil
import subprocess
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests"))
import support  # noqa: E402,F401

from argus_core.analysis import capgen  # noqa: E402

CAP = ROOT / "capabilities"
EVMAP = json.loads((CAP / "evidence_map.json").read_text())
TOOLS = json.loads((CAP / "tools.json").read_text())
EV = json.loads((CAP / "evidence.json").read_text())


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


REG = load(ROOT / "scripts" / "capability_registry.py", "argus_capreg_probe")
X, Q, M, F, P = ("metadata.exiftool.extract", "structure.qpdf.json", "disk.sleuthkit_mmls.mbr_table", "disk.sleuthkit.fls_listing",
                 "disk.sleuthkit_fls_partition.listing")
BASE = {"exiftool": "13.59", "qpdf": "11.9.0", "fls": "4.14.0", "mmls": "4.14.0", "mke2fs": "1.47.0", "debugfs": "1.47.0"}
# the dependency matrix: which capabilities a version change of each tool invalidates (docs/spec/CAPABILITY_REGISTRY.md, "Tool-version probe")
IMPACT = {"exiftool": {X}, "qpdf": {Q}, "fls": {F, P}, "mmls": {M, P}, "mke2fs": {F, P, M}, "debugfs": {F, P, M}}


def evidence(versions=None, extra=None):
    ev = copy.deepcopy(EV)
    env = {t: {"version": v} for t, v in (versions or BASE).items()}
    env.update(extra or {})
    ev["environment"]["observed_tool_versions"] = env
    return ev


def current(**changes):
    cur = {t: {"version": v} for t, v in BASE.items()}
    for t, v in changes.items():
        if v is None:
            cur.pop(t, None)
        else:
            cur[t] = v if isinstance(v, dict) else {"version": v}
    return cur


def probe(cur, ev=None):
    return REG.probe_tools(EVMAP, TOOLS, ev or evidence(), cur)


class Matrix(unittest.TestCase):
    def test_the_shipped_mapping_is_the_documented_matrix(self):
        self.assertEqual({cid: sorted(c["observed_tools"]) for cid, c in EVMAP["capabilities"].items()},
                         {X: ["exiftool"], Q: ["qpdf"], M: ["debugfs", "mke2fs", "mmls"], F: ["debugfs", "fls", "mke2fs"], P: ["debugfs", "fls", "mke2fs", "mmls"]})
        self.assertEqual({t: d["role"] for t, d in TOOLS["tools"].items()},
                         {"exiftool": "analyzer", "qpdf": "analyzer", "fls": "analyzer", "mmls": "analyzer", "mke2fs": "fixture_builder", "debugfs": "fixture_builder"})
        self.assertEqual(capgen.validate_inputs(EVMAP, json.loads((CAP / "fixtures.json").read_text()), json.loads((CAP / "dependencies.json").read_text()),
                                                ROOT, TOOLS), [])

    def test_unchanged_environment_affects_nothing(self):
        r = probe(current())
        self.assertEqual(r["affected"], [])
        for cid, c in r["capabilities"].items():
            self.assertEqual({t: x["state"] for t, x in c["tools"].items()}, {t: "ok" for t in EVMAP["capabilities"][cid]["observed_tools"]}, cid)


class VersionChange(unittest.TestCase):
    def test_each_tool_invalidates_exactly_its_capabilities(self):
        for tool, impacted in IMPACT.items():
            r = probe(current(**{tool: "99.0"}))
            self.assertEqual(set(r["affected"]), impacted, tool)
            for cid, c in r["capabilities"].items():
                if cid in impacted:
                    self.assertEqual(c["problems"], [tool], (tool, cid))
                    self.assertEqual(c["tools"][tool]["state"], "version_mismatch")
                    self.assertEqual((c["tools"][tool]["recorded"], c["tools"][tool]["current"]), (BASE[tool], "99.0"))
                else:                                                       # unaffected: nothing flagged, and the changed tool is "not applicable" to it
                    self.assertEqual((c["affected"], c["problems"]), (False, []), (tool, cid))
                    self.assertIn(tool, c["not_applicable"], (tool, cid))
                    self.assertTrue(all(x["state"] == "ok" for x in c["tools"].values()), (tool, cid))

    def test_a_fixture_builder_change_invalidates_the_disk_capabilities_but_not_the_pure_analyzers(self):
        self.assertEqual(set(probe(current(mke2fs="1.48.0"))["affected"]), {F, P, M})
        self.assertEqual({X, Q} & set(probe(current(mke2fs="1.48.0", debugfs="1.48.0"))["affected"]), set())

    def test_several_changes_union_their_impact(self):
        self.assertEqual(set(probe(current(exiftool="14.0", mmls="4.15.0"))["affected"]), {X, M, P})

    def test_an_unrelated_tool_is_never_a_dependency(self):
        r = probe(current(pdftk="3.3"), evidence(extra={"pdftk": {"version": "3.2"}}))     # changed, but listed by no capability
        self.assertEqual(r["affected"], [])
        for c in r["capabilities"].values():
            self.assertIn("pdftk", c["not_applicable"])
        self.assertEqual(probe(current(pdftk="3.3"))["affected"], [])                      # present only now: also irrelevant
        self.assertEqual(probe(current(pdftk=None))["affected"], [])


class Failures(unittest.TestCase):
    def test_a_missing_executable_affects_exactly_its_capabilities_and_is_named_as_such(self):
        for tool, impacted in IMPACT.items():
            r = probe(current(**{tool: {"version": None, "reason": "tool not found"}}))
            self.assertEqual(set(r["affected"]), impacted, tool)
            for cid in impacted:
                self.assertEqual(r["capabilities"][cid]["tools"][tool]["state"], "missing_executable", (tool, cid))
                self.assertEqual(r["capabilities"][cid]["tools"][tool]["recorded"], BASE[tool])

    def test_a_probe_failure_and_an_unparseable_version_are_distinct_states(self):
        r = probe(current(fls={"version": None, "reason": "probe failed (OSError)"}))
        self.assertEqual((set(r["affected"]), r["capabilities"][F]["tools"]["fls"]["state"]), ({F, P}, "probe_failed"))
        r = probe(current(fls={"version": None, "reason": "version not detected"}))
        self.assertEqual((set(r["affected"]), r["capabilities"][F]["tools"]["fls"]["state"]), ({F, P}, "unparseable_version"))
        r = probe(current(mke2fs={"version": None, "reason": "probe failed"}))
        self.assertEqual((set(r["affected"]), r["capabilities"][M]["tools"]["mke2fs"]["state"]), ({F, P, M}, "probe_failed"))

    def test_a_tool_the_probe_did_not_report_is_never_treated_as_unchanged(self):
        for tool, impacted in IMPACT.items():
            r = probe(current(**{tool: None}))
            self.assertEqual(set(r["affected"]), impacted, tool)
            self.assertEqual(r["capabilities"][sorted(impacted)[0]]["tools"][tool]["state"], "probe_failed")
        r = probe({})
        self.assertEqual(set(r["affected"]), ALL := {X, Q, M, F, P})
        self.assertEqual(set(probe(None)["affected"]), ALL)

    def test_a_baseline_that_never_detected_the_version_cannot_be_compared(self):
        ev = evidence({**BASE, "fls": None}, None)
        ev["environment"]["observed_tool_versions"]["fls"] = {"version": None, "reason": "tool not found"}
        r = probe(current(), ev)
        self.assertEqual(set(r["affected"]), {F, P})
        self.assertEqual(r["capabilities"][F]["tools"]["fls"]["state"], "baseline_undetected")

    def test_a_tool_the_evidence_never_recorded_is_a_missing_baseline(self):
        v = dict(BASE)
        del v["debugfs"]
        r = probe(current(), evidence(v))
        self.assertEqual(set(r["affected"]), {F, P, M})
        self.assertEqual({c["tools"]["debugfs"]["state"] for k, c in r["capabilities"].items() if k in (F, P, M)}, {"baseline_missing"})
        self.assertEqual(set(probe(current(), {"environment": {}})["affected"]), {X, Q, M, F, P})      # evidence without any observed versions


class Resolution(unittest.TestCase):
    def test_evidence_recorded_again_with_the_new_versions_clears_exactly_those_capabilities(self):
        cur = current(fls="4.15.0", qpdf="12.0.0")
        self.assertEqual(set(probe(cur)["affected"]), {F, P, Q})
        self.assertEqual(probe(cur, evidence({**BASE, "fls": "4.15.0", "qpdf": "12.0.0"}))["affected"], [])
        self.assertEqual(set(probe(cur, evidence({**BASE, "fls": "4.15.0"}))["affected"]), {Q})   # only the re-recorded tool's capabilities are cleared


class Cli(unittest.TestCase):
    """`check --probe-tools` end to end on a scratch copy of capabilities/ (the committed files are never written)."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="argus-probe-"))
        self.d = self.tmp / "capabilities"
        shutil.copytree(CAP, self.d)
        env = json.loads((self.d / "evidence.json").read_text())["environment"]["observed_tool_versions"]
        self.recorded = {t: dict(v) for t, v in env.items()}
        self.assertTrue(all(v.get("version") for v in self.recorded.values()), "the shipped evidence must record every tool's version")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_main(self, *argv, observe=None):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = REG.main(["--root", str(ROOT), "--dir", str(self.d), *argv], observe=observe)
        return rc, out.getvalue(), err.getvalue()

    def snapshot(self):
        return {p.name: p.read_bytes() for p in self.d.iterdir()}

    def test_unchanged_environment_passes_and_says_each_capability_was_probed(self):
        rc, out, err = self.run_main("check", "--probe-tools", observe=lambda: copy.deepcopy(self.recorded))
        self.assertEqual(rc, 0, err)
        self.assertEqual(len([ln for ln in out.splitlines() if ln.startswith("probe ok ")]), 5)
        self.assertNotIn("AFFECTED", err + out)

    def test_a_version_mismatch_fails_naming_exactly_the_affected_capabilities_and_writes_nothing(self):
        before = self.snapshot()
        cur = copy.deepcopy(self.recorded)
        cur["fls"] = {"version": "4.15.0"}
        rc, out, err = self.run_main("check", "--probe-tools", observe=lambda: cur)
        self.assertEqual(rc, 1)
        flagged = {ln.split("AFFECTED ")[1].strip() for ln in err.splitlines() if "AFFECTED " in ln}
        self.assertEqual(flagged, {F, P})
        self.assertIn("version_mismatch", err)
        self.assertIn(f"recorded {self.recorded['fls']['version']}, installed 4.15.0", err)
        for unaffected in (X, Q, M):
            self.assertNotIn("AFFECTED " + unaffected, err)
        self.assertEqual(self.snapshot(), before, "a mismatch must never rewrite the baseline evidence or the registry")

    def test_regenerating_the_registry_alone_does_not_clear_the_mismatch(self):
        cur = copy.deepcopy(self.recorded)
        cur["mke2fs"] = {"version": "1.48.0"}
        self.assertEqual(self.run_main("check", "--probe-tools", observe=lambda: cur)[0], 1)
        rc, _, err = self.run_main("generate", observe=lambda: self.fail("generate must never probe host tools"))
        self.assertEqual(rc, 0, err)
        rc, _, err = self.run_main("check", "--probe-tools", observe=lambda: cur)
        self.assertEqual(rc, 1)
        self.assertEqual({ln.split("AFFECTED ")[1].strip() for ln in err.splitlines() if "AFFECTED " in ln}, {F, P, M})
        # What does clear it is evidence recorded again with the new version (scripts/run_capability_tests.py), followed by `generate`.
        ev = json.loads((self.d / "evidence.json").read_text())
        ev["environment"]["observed_tool_versions"]["mke2fs"] = {"version": "1.48.0"}
        (self.d / "evidence.json").write_text(capgen.evidence_text(ev))
        self.assertEqual(self.run_main("generate")[0], 1, "a probe record made for the old evidence must be refused")
        self.assertEqual(self.run_main("record-probe", observe=lambda: cur)[0], 0)
        self.assertEqual(self.run_main("generate")[0], 0)
        rc, out, err = self.run_main("check", "--probe-tools", observe=lambda: cur)
        self.assertEqual(rc, 0, err)

    def test_missing_executable_and_probe_failure_fail_with_a_diagnostic(self):
        cur = copy.deepcopy(self.recorded)
        cur["qpdf"] = {"version": None, "reason": "tool not found"}
        rc, _, err = self.run_main("check", "--probe-tools", observe=lambda: cur)
        self.assertEqual(rc, 1)
        self.assertIn("missing_executable", err)
        self.assertEqual({ln.split("AFFECTED ")[1].strip() for ln in err.splitlines() if "AFFECTED " in ln}, {Q})

        def boom():
            raise OSError("no tools here")
        rc, _, err = self.run_main("check", "--probe-tools", observe=boom)
        self.assertEqual(rc, 1)
        self.assertIn("tool probe could not run", err)

    def test_probing_is_opt_in_and_a_plain_check_never_probes(self):
        rc, _, err = self.run_main("check", observe=lambda: self.fail("a plain check must not probe"))
        self.assertEqual(rc, 0, err)
        rc, _, err = self.run_main("generate", "--probe-tools")
        self.assertEqual(rc, 2)
        self.assertIn("never probes", err)

    def test_a_missing_tools_json_fails_the_check_closed(self):
        (self.d / "tools.json").unlink()
        rc, _, err = self.run_main("check")
        self.assertEqual(rc, 1)
        self.assertIn("cannot read inputs", err)


class NoHostProbingInTheLoader(unittest.TestCase):
    def test_the_api_loader_worker_and_sandbox_never_probe_tools(self):
        # capgen.py / depmanifest.py / golden.py are build-time modules (the generator); the runtime loader, API, worker and sandbox must not probe or read tools.json.
        runtime = [ROOT / "packages/core/argus_core/analysis/capabilities.py", *(ROOT / "services").rglob("*.py"), *(ROOT / "packages/core/argus_core/sandbox").rglob("*.py")]
        offenders = [f"{f.relative_to(ROOT)}: {n}" for f in runtime for n in ("observe_tools", "probe_tools", "tools.json", "run_capability_tests") if n in f.read_text()]
        self.assertEqual(offenders, [])
        core = [f for f in (ROOT / "packages/core/argus_core").rglob("*.py") if "observe_tools" in f.read_text() or "probe_tools" in f.read_text()]
        self.assertEqual([str(f.relative_to(ROOT)) for f in core], [])

    def test_generation_is_independent_of_the_installed_tools(self):
        et = capgen.evidence_text(EV)
        comps = capgen.all_components(EVMAP, json.loads((CAP / "fixtures.json").read_text()), ROOT, json.loads((CAP / "dependencies.json").read_text()))
        fx = json.loads((CAP / "fixtures.json").read_text())
        with mock.patch("shutil.which", return_value=None), mock.patch.dict("os.environ", {"PATH": "/nonexistent"}):
            pt = (CAP / "tool_probe.json").read_text()
            text = capgen.registry_text(capgen.build_registry(EVMAP, fx, et, EV, comps, json.loads(pt), pt))
        self.assertEqual(text, (CAP / "registry.json").read_text())


class ObserveTools(unittest.TestCase):
    """`observe_tools` (the implementation that records the baseline and that the probe reuses): every failure is an explicit reason, never a guess."""

    @classmethod
    def setUpClass(cls):
        cls.rct = load(ROOT / "scripts" / "run_capability_tests.py", "argus_rct_observe")
        import support_files as sf
        cls.sf = sf

    def observe(self, **patches):
        sf = self.sf
        old = (sf.exiftool_path, sf.qpdf_path, sf.fls_path, sf.mmls_path)
        try:
            sf.exiftool_path, sf.qpdf_path, sf.fls_path, sf.mmls_path = (patches.get(k, o) for k, o in zip(("exiftool", "qpdf", "fls", "mmls"), old))
            with mock.patch.dict(os.environ):                                 # observe_tools() exports ARGUS_*_PATH: keep that out of later tests
                return self.rct.observe_tools()
        finally:
            sf.exiftool_path, sf.qpdf_path, sf.fls_path, sf.mmls_path = old

    def test_the_real_environment_detects_every_tracked_tool(self):
        obs = self.observe()
        self.assertEqual(sorted(obs), sorted(TOOLS["tools"]))
        for t, v in obs.items():
            self.assertTrue(v.get("version"), (t, v))

    def test_a_missing_analyzer_is_reported_as_not_found(self):
        # hermetic: the tools this test is NOT about are present by construction (a found path + a probe that reports a version), so the logic is
        # checked on any machine; the real installed versions are test_the_real_environment_detects_every_tracked_tool's job
        from argus_core.analysis.exiftool import ExifToolAdapter
        from argus_core.analysis.mmls import SleuthKitMmlsAdapter
        with mock.patch.object(ExifToolAdapter, "probe", return_value=mock.Mock(version="13.59")), \
                mock.patch.object(SleuthKitMmlsAdapter, "probe", return_value=mock.Mock(version="4.14.0")):
            obs = self.observe(fls=lambda: None, qpdf=lambda: "/nonexistent/qpdf", exiftool=lambda: "/present/exiftool", mmls=lambda: "/present/mmls")
        self.assertEqual(obs["fls"], {"version": None, "reason": "tool not found"})
        self.assertEqual(obs["qpdf"]["version"], None)                         # a path that cannot be run is a failure, never a version
        self.assertTrue(obs["qpdf"]["reason"].startswith(("probe failed", "version not detected", "tool not found")))
        self.assertTrue(obs["exiftool"]["version"] and obs["mmls"]["version"])  # the others are unaffected

    def test_a_probe_that_raises_or_returns_no_version_is_explicit(self):
        from argus_core.analysis.exiftool import ExifToolAdapter
        found = {"exiftool": lambda: "/present/exiftool"}                      # hermetic: the probe is reached whether or not exiftool is installed
        with mock.patch.object(ExifToolAdapter, "probe", side_effect=OSError("boom")):
            self.assertEqual(self.observe(**found)["exiftool"], {"version": None, "reason": "probe failed (OSError)"})
        with mock.patch.object(ExifToolAdapter, "probe", return_value=mock.Mock(version="")):
            self.assertEqual(self.observe(**found)["exiftool"], {"version": None, "reason": "version not detected"})

    def test_e2fsprogs_tools_missing_unparseable_or_failing(self):
        rct = self.rct
        with mock.patch("shutil.which", return_value=None), mock.patch("os.path.exists", return_value=False):
            self.assertEqual(rct._probe_e2fs("debugfs"), {"version": None, "reason": "tool not found"})
        ok = subprocess.CompletedProcess([], 0, stdout="", stderr="debugfs 1.99.1 (1-Jan-2030)\n")
        with mock.patch("shutil.which", return_value="/x/debugfs"), mock.patch.object(rct.subprocess, "run", return_value=ok):
            self.assertEqual(rct._probe_e2fs("debugfs"), {"version": "1.99.1"})
        junk = subprocess.CompletedProcess([], 0, stdout="usage: whatever", stderr="")
        with mock.patch("shutil.which", return_value="/x/mke2fs"), mock.patch.object(rct.subprocess, "run", return_value=junk):
            self.assertEqual(rct._probe_e2fs("mke2fs"), {"version": None, "reason": "version not detected"})
        with mock.patch("shutil.which", return_value="/x/mke2fs"), mock.patch.object(rct.subprocess, "run", side_effect=OSError("x")):
            self.assertEqual(rct._probe_e2fs("mke2fs"), {"version": None, "reason": "probe failed"})
        with mock.patch("shutil.which", return_value="/x/mke2fs"), mock.patch.object(rct.subprocess, "run", side_effect=subprocess.TimeoutExpired("x", 1)):
            self.assertEqual(rct._probe_e2fs("mke2fs")["reason"], "probe failed")


class ToolsFileValidation(unittest.TestCase):
    def v(self, tools=None, evmap=None):
        return capgen.validate_tools(evmap or EVMAP, tools or TOOLS)

    def test_shipped_file_is_valid(self):
        self.assertEqual(self.v(), [])

    def test_rejections(self):
        t = copy.deepcopy(TOOLS)
        t["tools"]["fls"]["role"] = "magic"
        self.assertTrue([p for p in self.v(t) if "role must be" in p])
        t = copy.deepcopy(TOOLS)
        t["tools"]["fls"]["why"] = " "
        self.assertTrue([p for p in self.v(t) if "`why`" in p])
        t = copy.deepcopy(TOOLS)
        del t["tools"]["debugfs"]
        self.assertTrue([p for p in self.v(t) if "debugfs" in p and "not described" in p])
        t = copy.deepcopy(TOOLS)
        t["tools"]["pdftk"] = {"role": "analyzer", "why": "x"}
        self.assertTrue([p for p in self.v(t) if "pdftk" in p and "used by no capability" in p])
        em = copy.deepcopy(EVMAP)
        em["capabilities"][Q]["observed_tools"] = []
        self.assertTrue([p for p in self.v(evmap=em) if "observed_tools must list" in p])
        self.assertTrue(capgen.validate_tools(EVMAP, {}))


if __name__ == "__main__":
    unittest.main()
