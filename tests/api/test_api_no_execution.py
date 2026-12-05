"""The API process must not execute analysis tools. Static checks (source and import level) plus a runtime refusal.
These prove the code path does not exist in the API package; they do not, by themselves, prove isolation of anything."""
import ast
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from support_api import ROOT, make_service, require_stack  # noqa: E402

API = ROOT / "services" / "api" / "argus_api"
FORBIDDEN_MODULES = ("subprocess", "argus_core.sandbox", "argus_core.analysis.runner", "pty", "ctypes", "multiprocessing")
FORBIDDEN_NAMES = {"run_analysis", "run_isolated", "run_forever", "RuncBackend", "UnsafeLocalBackend", "Popen", "system"}


class ApiNeverExecutesTools(unittest.TestCase):
    def test_api_package_has_no_execution_primitives(self):
        for f in sorted(API.glob("*.py")):
            tree = ast.parse(f.read_text(), str(f))
            for n in ast.walk(tree):
                mods = []
                if isinstance(n, ast.Import):
                    mods = [a.name for a in n.names]
                elif isinstance(n, ast.ImportFrom):
                    mods = [n.module or ""] + [f"{n.module}.{a.name}" for a in n.names]
                for m in mods:
                    self.assertFalse(any(m == x or m.startswith(x + ".") for x in FORBIDDEN_MODULES), f"{f.name} imports {m}")
                name = n.attr if isinstance(n, ast.Attribute) else n.id if isinstance(n, ast.Name) else None
                self.assertNotIn(name, FORBIDDEN_NAMES, f"{f.name} references {name}")
            self.assertNotIn("os.system", f.read_text())

    def test_api_refuses_a_service_that_runs_tools_in_process(self):
        require_stack()
        import tempfile
        from argus_api.app import Api
        from argus_api.settings import ApiSettings
        from argus_core.errors import ConfigError
        from argus_core.service import EvidenceService
        from argus_core.session_auth import PasswordSessionAuthenticator
        from argus_core.passwords import Argon2idHasher, Argon2Params
        d = Path(tempfile.mkdtemp())
        hasher = Argon2idHasher(Argon2Params(64, 1, 1), production=False)
        svc = EvidenceService.open(d / "data", lambda r: PasswordSessionAuthenticator(r, hasher=hasher))   # default: in-process on
        with self.assertRaises(ConfigError):
            Api(svc, ApiSettings())

    def test_the_server_entry_point_builds_the_service_without_in_process_analysis(self):
        self.assertIn("inprocess_analysis=False", (API / "server.py").read_text())


if __name__ == "__main__":
    unittest.main()
