"""The capability -> external-tool mapping (`observed_tools` in capabilities/evidence_map.json, roles in capabilities/tools.json) is checked against the
executables the mapped tests ACTUALLY start, not against what anyone assumes: every mapped test of a capability is run in-process with `subprocess.Popen`
observed. The executables that were really started must equal the capability's declared tools exactly; the roles must agree with how they were started
(an analyzer is run through the isolated runner, a fixture builder is started directly by the test support code and never through it).

Scope: it proves the mapping for what the mapped tests execute. It cannot see a tool that a code path not exercised by those tests would start, and it does
not hash or version the isolation wrapper (`unshare`, util-linux; `/usr/bin/env -i`, coreutils) or `/bin/true` (the runner's own self-check); they are listed as untracked below."""
import importlib.util
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "packages" / "core"), str(ROOT / "tests"), str(ROOT / "scripts")]

EVMAP = json.loads((ROOT / "capabilities" / "evidence_map.json").read_text())
TOOLS = json.loads((ROOT / "capabilities" / "tools.json").read_text())["tools"]
# Executables the mapped tests start that are NOT version-tracked, with the reason. Anything else that is started fails this test.
UNTRACKED = {"unshare": "isolation wrapper of the runner (util-linux); not a forensic tool, behaviour covered by the isolation group",
             "true": "/bin/true, started by the runner's own network-isolation self-check",
             "perl": "interpreter of the exiftool script (ExifTool is a Perl program; its own version is tracked, the interpreter's is not)",
             "env": "/usr/bin/env -i, part of the isolation wrapper: it sets the tool's environment again inside the namespace (a capability unshare "
                    "makes glibc strip TMPDIR); coreutils, not a forensic tool"}
INTERPRETERS = ("perl",)


def load_runner():
    spec = importlib.util.spec_from_file_location("argus_rct_trace", ROOT / "scripts" / "run_capability_tests.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def exe_of(argv):
    """The programs a Popen really starts, and whether it went through the isolated runner: through `unshare ... -- <exe>` it is the program after the
    `--`; for an interpreter (perl) it is the interpreter AND the script it runs. Returns (list of basenames, wrapped)."""
    wrapped = False
    wrapper = []
    if os.path.basename(argv[0]) == "unshare" and "--" in argv:
        argv, wrapped, wrapper = argv[argv.index("--") + 1:], True, ["unshare"]
        if argv[:2] == ["/usr/bin/env", "-i"]:                         # the runner's env(1) step: skip it and its NAME=VALUE assignments
            argv = argv[2:]
            while argv and "=" in argv[0]:
                argv = argv[1:]
            wrapper.append("env")
    first = os.path.basename(argv[0])
    out = [first]
    if first in INTERPRETERS:
        script = next((a for a in argv[1:] if not a.startswith("-")), None)
        if script:
            out.append(os.path.basename(script))
    return out + wrapper, wrapped


class ToolTrace(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        rct = load_runner()
        cls.seen = {}                                        # capability -> {exe basename: [wrapped bools]}
        orig = subprocess.Popen.__init__
        current = {}

        def hook(self, args, *a, **k):
            argv = [str(x) for x in (args if isinstance(args, (list, tuple)) else [args])]
            if argv and "cid" in current:
                exes, wrapped = exe_of(argv)
                for exe in exes:
                    cls.seen[current["cid"]].setdefault(exe, []).append(wrapped and exe not in ("unshare", "env"))
            return orig(self, args, *a, **k)

        subprocess.Popen.__init__ = hook
        try:
            for cid, c in sorted(EVMAP["capabilities"].items()):
                current["cid"] = cid
                cls.seen[cid] = {}
                for t in c["tests"]:
                    r = rct.run_one(t["id"], ROOT)
                    if r["outcome"] != "passed":
                        raise AssertionError(f"{t['id']} did not pass while tracing ({r['outcome']}): the trace would be incomplete")
                current.clear()
        finally:
            subprocess.Popen.__init__ = orig

    def test_started_executables_equal_the_declared_tools_exactly(self):
        for cid, c in sorted(EVMAP["capabilities"].items()):
            started = set(self.seen[cid])
            unknown = started - set(TOOLS) - set(UNTRACKED)
            self.assertEqual(unknown, set(), f"{cid}: started executables that are neither tracked tools nor listed as untracked: {sorted(unknown)}")
            self.assertEqual(sorted(started & set(TOOLS)), sorted(c["observed_tools"]), cid)

    def test_negative_control_an_unlisted_tool_would_be_reported(self):
        # Before Phase 19.1 the map omitted debugfs although the disk tests start it: the same comparison must expose that omission.
        for cid in ("disk.sleuthkit.fls_listing", "disk.sleuthkit_fls_partition.listing", "disk.sleuthkit_mmls.mbr_table"):
            old = sorted(set(EVMAP["capabilities"][cid]["observed_tools"]) - {"debugfs"})
            self.assertIn("debugfs", self.seen[cid], cid)
            self.assertNotEqual(sorted(set(self.seen[cid]) & set(TOOLS)), old, cid)

    def test_expected_matrix(self):                           # the matrix documented in docs/spec/CAPABILITY_REGISTRY.md, asserted literally
        want = {"metadata.exiftool.extract": ["exiftool"], "structure.qpdf.json": ["qpdf"],
                "disk.sleuthkit_mmls.mbr_table": ["debugfs", "mke2fs", "mmls"],
                "disk.sleuthkit.fls_listing": ["debugfs", "fls", "mke2fs"],
                "disk.sleuthkit_fls_partition.listing": ["debugfs", "fls", "mke2fs", "mmls"]}
        self.assertEqual({cid: sorted(c["observed_tools"]) for cid, c in EVMAP["capabilities"].items()}, want)

    def test_mmls_capability_does_not_run_fls_and_the_listing_capability_does_not_run_mmls(self):
        self.assertNotIn("fls", self.seen["disk.sleuthkit_mmls.mbr_table"])
        self.assertNotIn("mmls", self.seen["disk.sleuthkit.fls_listing"])

    def test_roles_agree_with_how_the_tools_were_started(self):
        from argus_core.analysis.capabilities import OBSERVED_KEY
        analyzers = set(OBSERVED_KEY.values())
        for name, d in TOOLS.items():
            self.assertEqual(d["role"] == "analyzer", name in analyzers, f"{name}: tools.json role vs the adapters' tool")
        for cid, started in self.seen.items():
            for exe, wrapped in started.items():
                if exe in TOOLS and TOOLS[exe]["role"] == "fixture_builder":
                    self.assertFalse(any(wrapped), f"{cid}: fixture builder {exe} was run through the isolated runner")
                if exe in TOOLS and TOOLS[exe]["role"] == "analyzer":
                    self.assertTrue(any(wrapped), f"{cid}: analyzer {exe} was never run through the isolated runner")

    def test_every_tool_description_is_used_by_a_capability(self):
        used = {t for c in EVMAP["capabilities"].values() for t in c["observed_tools"]}
        self.assertEqual(used, set(TOOLS))


if __name__ == "__main__":
    unittest.main()
