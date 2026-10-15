"""The worker-through-real-runc suite (real ExifTool, scripted hostile tools, rootfs tamper) with the optional user namespace ON."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import test_worker_runc as base  # noqa: E402

for _n in ("RealExifTool", "ScriptedTools", "RootfsTamper"):
    globals()[f"Userns{_n}"] = type(f"Userns{_n}", (getattr(base, _n),), {"userns": True, "__module__": __name__})
del base
if __name__ == "__main__":
    unittest.main()
