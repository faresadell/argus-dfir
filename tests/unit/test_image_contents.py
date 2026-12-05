"""The production image must contain every data directory the code reads at run time. Regression: the image once shipped without
deploy/sigma and deploy/yara, so Sigma and YARA silently reported missing_dependency in Docker."""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
RUNTIME_DATA = ("deploy/sigma", "deploy/yara", "deploy/playbooks", "deploy/hunts", "deploy/collectors")


class ImageContents(unittest.TestCase):
    def test_every_runtime_data_directory_is_copied(self):
        df = (ROOT / "deploy/docker/Dockerfile.argus").read_text()
        copied = set(re.findall(r"^COPY\s+(deploy/[\w/-]+)\s+\1\s*$", df, re.M))
        for d in RUNTIME_DATA:
            self.assertTrue((ROOT / d).is_dir(), d)
            self.assertIn(d, copied, f"{d} is read at run time but not copied into the image")

    def test_runtime_data_directories_are_referenced_by_code(self):
        code = "\n".join(p.read_text() for p in (ROOT / "packages/core/argus_core").rglob("*.py"))
        for d in RUNTIME_DATA:
            self.assertIn(d.split("/")[1], code, f"{d} listed but unused")


if __name__ == "__main__":
    unittest.main()
