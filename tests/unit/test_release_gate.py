"""Rule 3 release gate: `capability_registry.py release-check` is the authoritative release-validation command. It always observes the installed tools
(no flag to omit; `check --strict` implies the probe too), checks them against evidence.json, tool_probe.json and registry.json, applies the explicit
policy for `unverified` capabilities and prints a receipt bound to the artifacts it checked. Scratch copies of capabilities/ and injected observations only."""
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


REG = load(ROOT / "scripts" / "capability_registry.py", "argus_capreg_gate")
X, Q, M, F, P = ("metadata.exiftool.extract", "structure.qpdf.json", "disk.sleuthkit_mmls.mbr_table", "disk.sleuthkit.fls_listing",
                 "disk.sleuthkit_fls_partition.listing")
ALL = {X, Q, M, F, P}


class Gate(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="argus-gate-"))
        self.d = self.tmp / "capabilities"
        shutil.copytree(CAP, self.d)
        self.recorded = {t: dict(v) for t, v in json.loads((self.d / "evidence.json").read_text())["environment"]["observed_tool_versions"].items()}
        self.calls = 0

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def env(self, **changes):
        cur = copy.deepcopy(self.recorded)
        for t, v in changes.items():
            if v is None:
                cur.pop(t, None)
            else:
                cur[t] = v if isinstance(v, dict) else {"version": v}
        return cur

    def run_main(self, *argv, cur=None):
        def observe():
            self.calls += 1
            if isinstance(cur, Exception):
                raise cur
            return copy.deepcopy(self.recorded if cur is None else cur)
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = REG.main(["--root", str(ROOT), "--dir", str(self.d), *argv], observe=observe)
        return rc, out.getvalue(), err.getvalue()

    def snap(self):
        return {p.name: p.read_bytes() for p in self.d.iterdir()}

    def statuses(self):
        return {c: v["status"] for c, v in json.loads((self.d / "registry.json").read_text())["capabilities"].items()}

    def record_and_generate(self, cur):
        self.assertEqual(self.run_main("record-probe", cur=cur)[0], 0)
        self.assertEqual(self.run_main("generate")[0], 0)

    @staticmethod
    def flagged(err):
        return {ln.split("AFFECTED ")[1].strip() for ln in err.splitlines() if "AFFECTED " in ln}


class GapClosed(Gate):
    def test_the_shipped_release_passes_and_the_receipt_is_bound_to_the_artifacts(self):
        rc, out, err = self.run_main("release-check", "--receipt", str(self.tmp / "receipt.json"))
        self.assertEqual(rc, 0, err)
        self.assertIn("RELEASE-CHECK PASSED", out)
        rec = json.loads((self.tmp / "receipt.json").read_text())
        self.assertEqual(rec["evidence_sha256"], capgen.sha256_text((self.d / "evidence.json").read_text()))
        self.assertEqual(rec["registry_sha256"], capgen.sha256_text((self.d / "registry.json").read_text()))
        self.assertEqual(rec["tool_probe_sha256"], capgen.sha256_text((self.d / "tool_probe.json").read_text()))
        self.assertEqual(rec["statuses"], {c: "tested" for c in ALL})
        self.assertEqual(rec["unverified_accepted"], [])
        self.assertEqual(rec["tools_observed"], {t: v["version"] for t, v in sorted(self.recorded.items())})

    def test_a_changed_tool_with_no_recorded_probe_cannot_be_released_by_any_strict_path(self):
        cur = self.env(fls="4.15.0")
        before = self.snap()
        for argv in (("release-check",), ("check", "--strict"), ("check", "--strict", "--probe-tools")):
            with self.subTest(argv=argv):
                rc, _, err = self.run_main(*argv, cur=cur)
                self.assertEqual(rc, 1)
                self.assertEqual(self.flagged(err), {F, P})
                self.assertIn("drift not recorded for", err)
                for unrelated in (X, Q, M):
                    self.assertNotIn("AFFECTED " + unrelated, err)
        self.assertEqual(self.snap(), before, "validation never writes")
        # the artifact in that state still says `tested` - which is exactly what the gate refuses to release
        self.assertEqual(self.statuses(), {c: "tested" for c in ALL})

    def test_the_probe_cannot_be_omitted_from_the_gate(self):
        self.assertEqual(self.run_main("release-check")[0], 0)
        self.assertEqual(self.calls, 1)
        self.calls = 0
        self.assertEqual(self.run_main("check", "--strict")[0], 0)
        self.assertEqual(self.calls, 1, "--strict implies the probe")
        self.calls = 0
        self.assertEqual(self.run_main("check")[0], 0)
        self.assertEqual(self.calls, 0, "only a non-strict (development) check does not probe")

    def test_generate_alone_cannot_bypass_the_gate(self):
        cur = self.env(qpdf="12.0")
        for _ in range(2):
            self.assertEqual(self.run_main("generate")[0], 0)
        rc, _, err = self.run_main("release-check", cur=cur)
        self.assertEqual(rc, 1)
        self.assertEqual(self.flagged(err), {Q})
        self.assertEqual(self.calls, 1)

    def test_options_that_only_make_sense_for_the_gate_are_refused_elsewhere(self):
        self.assertEqual(self.run_main("check", "--allow-unverified")[0], 2)
        self.assertEqual(self.run_main("generate", "--receipt", str(self.tmp / "r"))[0], 2)
        self.assertEqual(self.run_main("generate", "--probe-tools")[0], 2)


class FailClosedAtTheGate(Gate):
    def test_missing_tool_failed_probe_unparseable_version_and_unrunnable_probe_never_pass(self):
        cases = {"missing_executable": ({"mmls": {"version": None, "reason": "tool not found"}}, {M, P}),
                 "unparseable_version": ({"exiftool": {"version": None, "reason": "version not detected: x"}}, {X}),
                 "probe_failed": ({"qpdf": {"version": None, "reason": "probe failed (timeout)"}}, {Q}),
                 "unreported": ({"fls": None}, {F, P})}
        for state, (chg, hit) in cases.items():
            with self.subTest(state=state):
                rc, _, err = self.run_main("release-check", cur=self.env(**chg))
                self.assertEqual(rc, 1)
                self.assertEqual(self.flagged(err), hit)
                self.assertIn("probe_failed" if state == "unreported" else state, err)
        rc, _, err = self.run_main("release-check", cur=OSError("no tools"))
        self.assertEqual(rc, 1)
        self.assertIn("tool probe could not run", err)

    def test_missing_stale_or_edited_artifacts_fail_validation(self):
        shipped = self.snap()
        scenarios = {}

        def missing_probe():
            (self.d / "tool_probe.json").unlink()

        def stale_evidence():
            ev = json.loads((self.d / "evidence.json").read_text())
            ev["environment"]["observed_tool_versions"]["qpdf"] = {"version": "12.0"}
            (self.d / "evidence.json").write_text(capgen.evidence_text(ev))

        def edited_probe():
            r = json.loads((self.d / "tool_probe.json").read_text())
            r["note"] = "edited"
            (self.d / "tool_probe.json").write_text(capgen.probe_text(r))

        def edited_registry_status():
            r = json.loads((self.d / "registry.json").read_text())
            r["capabilities"][Q]["status"] = "supported"
            (self.d / "registry.json").write_text(capgen.registry_text(r))

        def edited_registry_hash():
            (self.d / "registry.sha256").write_text("0" * 64 + "  registry.json\n")

        def missing_registry():
            (self.d / "registry.json").unlink()

        for name, fn in {"missing_probe": missing_probe, "stale_evidence": stale_evidence, "edited_probe": edited_probe,
                         "edited_registry_status": edited_registry_status, "edited_registry_hash": edited_registry_hash, "missing_registry": missing_registry}.items():
            with self.subTest(name=name):
                for n, b in shipped.items():
                    (self.d / n).write_bytes(b)
                fn()
                rc, out, err = self.run_main("release-check")
                self.assertEqual(rc, 1, name)
                self.assertNotIn("RELEASE-CHECK PASSED", out)

    def test_drift_recorded_for_other_evidence_cannot_be_released(self):
        self.record_and_generate(self.env(qpdf="12.0"))
        ev = json.loads((self.d / "evidence.json").read_text())
        ev["environment"]["observed_tool_versions"]["qpdf"] = {"version": "12.0"}
        (self.d / "evidence.json").write_text(capgen.evidence_text(ev))
        rc, _, err = self.run_main("release-check", cur=self.env(qpdf="12.0"))
        self.assertEqual(rc, 1)
        self.assertIn("different evidence.json", err)


class UnverifiedPolicy(Gate):
    """POLICY: a release must not contain an `unverified`/`failed` capability unless the operator passes --allow-unverified; then the artifact and the
    receipt name each of them truthfully. `unverified` is never reported or counted as `tested`."""

    def test_recorded_drift_is_unverified_blocks_the_release_and_names_exactly_the_capabilities(self):
        cur = self.env(mke2fs="1.48.0")
        self.record_and_generate(cur)
        self.assertEqual({c for c, s in self.statuses().items() if s == "unverified"}, {F, P, M})
        self.assertEqual({c for c, s in self.statuses().items() if s == "tested"}, {X, Q})
        rc, out, err = self.run_main("release-check", cur=cur)
        self.assertEqual(rc, 1)
        self.assertNotIn("RELEASE-CHECK PASSED", out)
        self.assertEqual({ln.split("RELEASE BLOCKED: ")[1].split(" is ")[0] for ln in err.splitlines() if "RELEASE BLOCKED: " in ln}, {F, P, M})
        self.assertIn("tool_drift", err)

    def test_an_explicit_acknowledgement_releases_it_truthfully(self):
        cur = self.env(mke2fs="1.48.0")
        self.record_and_generate(cur)
        rc, out, err = self.run_main("release-check", "--allow-unverified", "--receipt", str(self.tmp / "r.json"), cur=cur)
        self.assertEqual(rc, 0, err)
        self.assertIn("RELEASE-CHECK PASSED with 3 accepted unverified", out)
        rec = json.loads((self.tmp / "r.json").read_text())
        self.assertEqual(rec["unverified_accepted"], sorted({F, P, M}))
        self.assertEqual({c for c, s in rec["statuses"].items() if s == "tested"}, {X, Q})
        self.assertEqual(rec["statuses"], self.statuses())

    def test_an_acknowledgement_never_hides_inconsistent_artifacts_or_unrecorded_drift(self):
        rc, _, err = self.run_main("release-check", "--allow-unverified", cur=self.env(qpdf="12.0"))
        self.assertEqual(rc, 1)
        self.assertEqual(self.flagged(err), {Q})
        self.record_and_generate(self.env(qpdf="12.0"))
        rc, _, err = self.run_main("release-check", "--allow-unverified", cur=self.env())
        self.assertEqual(rc, 1, "recorded drift that disappeared is a disagreement")
        self.assertIn("recorded drift no longer observed for: " + Q, err)

    def test_an_unrelated_tool_does_not_change_the_gate(self):
        cur = self.env(perl={"version": "5.99"}, unshare={"version": "9"})
        rc, out, err = self.run_main("release-check", cur=cur)
        self.assertEqual(rc, 0, err)
        self.assertEqual(json.loads(out[out.index("{"):])["unverified_accepted"], [])


class FailedAndUnsupportedPolicy(Gate):
    """POLICY: `failed` is never waivable (not even with --allow-unverified); `unverified` is waivable; `unsupported` is a declared state, reported as such and
    never promoted or confused with `failed`. No status is rewritten or hidden by the gate."""

    def fail_a_test_of(self, cid):
        ev = json.loads((self.d / "evidence.json").read_text())
        evmap = json.loads((self.d / "evidence_map.json").read_text())
        tid = evmap["capabilities"][cid]["tests"][0]["id"]
        ev["results"][tid]["outcome"] = "failed"
        (self.d / "evidence.json").write_text(capgen.evidence_text(ev))

    def blocked_lines(self, err):
        return {ln.split("RELEASE BLOCKED")[1].split(": ", 1)[1].split(" is ")[0]: ln for ln in err.splitlines() if "RELEASE BLOCKED" in ln}

    def test_a_failed_capability_is_rejected_with_and_without_the_flag_and_no_receipt_is_written(self):
        self.fail_a_test_of(Q)
        self.record_and_generate(self.env())
        self.assertEqual(self.statuses()[Q], "failed")
        before = self.snap()
        for argv in (("release-check",), ("release-check", "--allow-unverified")):
            with self.subTest(argv=argv):
                rc, out, err = self.run_main(*argv, "--receipt", str(self.tmp / "no-receipt.json"))
                self.assertEqual(rc, 1)
                self.assertEqual(set(self.blocked_lines(err)), {Q})
                self.assertIn("never waivable", err)
                self.assertNotIn("RELEASE-CHECK PASSED", out)
        self.assertFalse((self.tmp / "no-receipt.json").exists())
        self.assertEqual(self.snap(), before, "the gate never rewrites a status")
        self.assertEqual(self.statuses()[Q], "failed", "a failed capability is never presented as unverified or tested")

    def test_mixed_failed_and_drifted_unverified_capabilities_the_flag_waives_only_the_unverified_ones(self):
        self.fail_a_test_of(Q)
        self.record_and_generate(self.env(mke2fs="1.48.0"))
        self.assertEqual(self.statuses(), {Q: "failed", F: "unverified", P: "unverified", M: "unverified", X: "tested"})
        rc, _, err = self.run_main("release-check", cur=self.env(mke2fs="1.48.0"))
        self.assertEqual(rc, 1)
        self.assertEqual(set(self.blocked_lines(err)), {Q, F, P, M}, "without the flag every non-tested capability blocks, each named")
        rc, out, err = self.run_main("release-check", "--allow-unverified", cur=self.env(mke2fs="1.48.0"))
        self.assertEqual(rc, 1)
        self.assertEqual(set(self.blocked_lines(err)), {Q}, "with the flag only the failed capability blocks")
        self.assertEqual(self.statuses(), {Q: "failed", F: "unverified", P: "unverified", M: "unverified", X: "tested"})

    def test_once_the_failure_is_fixed_the_unverified_drift_can_be_accepted_and_is_reported_truthfully(self):
        self.record_and_generate(self.env(mke2fs="1.48.0"))
        rc, out, err = self.run_main("release-check", "--allow-unverified", "--receipt", str(self.tmp / "r.json"), cur=self.env(mke2fs="1.48.0"))
        self.assertEqual(rc, 0, err)
        rec = json.loads((self.tmp / "r.json").read_text())
        self.assertEqual(rec["unverified_accepted"], sorted({F, P, M}))
        self.assertEqual(rec["statuses"], {F: "unverified", P: "unverified", M: "unverified", X: "tested", Q: "tested"})
        self.assertEqual(rec["statuses"], self.statuses())
        view = capabilities.load(self.d)
        self.assertEqual({c["capability"]: c["status"] for c in view.capabilities}, rec["statuses"], "the API view says the same as the receipt")

    def test_unverified_from_stale_evidence_is_also_rejected_by_default_and_waivable_and_never_shown_as_tested(self):
        ev = json.loads((self.d / "evidence.json").read_text())
        ev["components"][X]["test_code"] = "0" * 64
        (self.d / "evidence.json").write_text(capgen.evidence_text(ev))
        self.record_and_generate(self.env())
        self.assertEqual(self.statuses()[X], "unverified")
        rc, _, err = self.run_main("release-check")
        self.assertEqual(rc, 1)
        self.assertIn("stale_evidence", self.blocked_lines(err)[X])
        rc, out, err = self.run_main("release-check", "--allow-unverified")
        self.assertEqual(rc, 0, err)
        self.assertEqual(json.loads(out[out.index("{"):])["statuses"][X], "unverified")

    def test_unsupported_is_reported_as_declared_never_promoted_and_never_a_failure(self):
        evmap = json.loads((self.d / "evidence_map.json").read_text())
        evmap["capabilities"][X]["unsupported"] = "declared unsupported for this test"
        (self.d / "evidence_map.json").write_text(json.dumps(evmap, indent=1, sort_keys=True) + "\n")
        self.record_and_generate(self.env())
        self.assertEqual(self.statuses()[X], "unsupported")
        rc, out, err = self.run_main("release-check")
        self.assertEqual(rc, 0, err)
        rec = json.loads(out[out.index("{"):])
        self.assertEqual(rec["unsupported_declared"], [X])
        self.assertEqual(rec["statuses"][X], "unsupported")
        self.assertEqual(rec["unverified_accepted"], [])
        # a declared-unsupported capability does not mask a failure elsewhere, with or without the flag
        self.fail_a_test_of(Q)
        self.record_and_generate(self.env())
        for argv in (("release-check",), ("release-check", "--allow-unverified")):
            rc, _, err = self.run_main(*argv)
            self.assertEqual(rc, 1)
            self.assertEqual(set(self.blocked_lines(err)), {Q})


class Revalidation(Gate):
    def test_status_is_restored_only_by_tests_then_record_probe_then_generate_and_the_gate_then_passes(self):
        cur = self.env(fls="4.15.0")
        self.record_and_generate(cur)
        self.assertEqual(self.run_main("release-check", cur=cur)[0], 1)
        # a new probe and a new registry over the OLD evidence restore nothing
        self.record_and_generate(cur)
        self.assertEqual({c for c, s in self.statuses().items() if s == "unverified"}, {F, P})
        self.assertEqual(self.run_main("release-check", cur=cur)[0], 1)
        # the documented workflow: tests rerun -> evidence records the new version
        ev = json.loads((self.d / "evidence.json").read_text())
        ev["environment"]["observed_tool_versions"]["fls"] = {"version": "4.15.0"}
        (self.d / "evidence.json").write_text(capgen.evidence_text(ev))
        self.assertEqual(self.run_main("release-check", cur=cur)[0], 1, "the old probe record is stale for the new evidence")
        self.assertEqual(self.run_main("generate")[0], 1)
        self.record_and_generate(cur)
        self.assertEqual(self.statuses(), {c: "tested" for c in ALL})
        rc, out, err = self.run_main("release-check", cur=cur)
        self.assertEqual(rc, 0, err)
        self.assertIn("RELEASE-CHECK PASSED", out)


class NoRuntimeProbing(unittest.TestCase):
    def test_the_loader_reads_files_only(self):
        with mock.patch("shutil.which", side_effect=AssertionError("must not look for tools")), mock.patch("subprocess.run", side_effect=AssertionError("must not run tools")), \
                mock.patch("subprocess.Popen", side_effect=AssertionError("must not start tools")):
            view = capabilities.load(CAP)
        self.assertEqual(view.state, "available", view.problems)
        self.assertEqual({c["capability"]: c["status"] for c in view.capabilities}, {c: "tested" for c in ALL})

    def test_no_runtime_module_knows_the_gate_or_the_probe(self):
        runtime = [ROOT / "packages/core/argus_core/analysis/capabilities.py", *(ROOT / "services").rglob("*.py"), *(ROOT / "packages/core/argus_core/sandbox").rglob("*.py")]
        offenders = [f"{f.relative_to(ROOT)}: {n}" for f in runtime for n in ("release-check", "release_check", "record-probe", "tool_probe", "observe_tools", "probe_tools", "run_capability_tests")
                     if n in f.read_text()]
        self.assertEqual(offenders, [])


if __name__ == "__main__":
    unittest.main()
