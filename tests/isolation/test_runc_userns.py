"""The SAME container-boundary suite as test_runc_boundaries.py, with the optional user-namespace mode ON
(`RuncBackend(user_namespace=True)`: container uid 0..65535 -> host 100000..165535). Every boundary is observed from inside a real
container again. Where the mode itself changes the observable result, test_runc_userns_specific.py (same file, below) asserts it."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import support_sandbox  # noqa: E402
import test_runc_boundaries as base  # noqa: E402


def _build():
    g = globals()
    for name in ("IdentityAndPrivileges", "SeccompControl", "FilesystemBoundary", "NetworkBoundary", "ResourceLimits",
                 "FailClosed", "RealToolInContainer"):
        c = getattr(base, name)

        def setup(cls):
            cls.backend = support_sandbox.require_runc(user_namespace=True)
        attrs = {"setUpClass": classmethod(setup), "__module__": __name__}
        if name == "FailClosed":
            attrs["test_isolation_report_describes_what_was_applied"] = lambda self: None  # replaced by UsernsSpecific
        g[f"Userns{name}"] = type(f"Userns{name}", (c,), attrs)


_build()


class UsernsSpecific(base.Box):
    @classmethod
    def setUpClass(cls):
        cls.backend = support_sandbox.require_runc(user_namespace=True)

    def test_the_container_really_runs_in_a_user_namespace_mapped_away_from_host_ids(self):
        out = self.kv('open(F,"</proc/self/uid_map"); my $l=<F>; $l=~s/\s+/ /g; print "uid_map=$l\n"; '
                      'open(G,"</proc/self/gid_map"); $l=<G>; $l=~s/\s+/ /g; print "gid_map=$l\n";')
        self.assertEqual(out["uid_map"].strip(), "0 100000 65536")
        self.assertEqual(out["gid_map"].strip(), "0 100000 65536")

    def test_isolation_report_says_user_namespace_and_still_no_apparmor(self):
        iso = self.perl('print "x"').isolation
        self.assertTrue(iso["user_namespace"])
        self.assertEqual(iso["apparmor"], "not configured")
        self.assertEqual(iso["user"], {"uid": 65534, "gid": 65534})

    def test_unmappable_rootfs_location_fails_closed_instead_of_running_without_the_namespace(self):
        """A rootfs under a 0700 directory cannot be reached by the mapped root: the self-test must fail, never silently fall back."""
        import os
        import shutil
        import tempfile
        from argus_core.sandbox.rootfs import write_manifest
        from argus_core.sandbox.runc import RuncBackend
        src = Path(self.backend.base)
        tmp = Path(tempfile.mkdtemp(prefix="argus-userns-closed-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        os.chmod(tmp, 0o700)
        shutil.copytree(src, tmp / "b", symlinks=True)
        b = RuncBackend(base_dir=str(tmp / "b"), state_dir=str(tmp / "s"), user_namespace=True)
        st = b.status()
        self.assertFalse(st.ok, st.reasons)
        # the same tree without the user namespace works from the same 0700 location: only the optional mode failed
        b2 = RuncBackend(base_dir=str(tmp / "b"), state_dir=str(tmp / "s2"), user_namespace=False)
        self.assertTrue(b2.status().ok, b2.status().reasons)


del base
if __name__ == "__main__":
    unittest.main()
