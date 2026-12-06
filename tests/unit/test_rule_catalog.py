"""Every rule the engine can emit has an explanation entry (engine/rule_catalog.py), so no finding ships unexplained."""
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "core"))
from argus_core.engine import rule_catalog as RC  # noqa: E402
from argus_core.engine.parsers import linuxart  # noqa: E402

ENGINE = ROOT / "packages" / "core" / "argus_core" / "engine"
EMIT = re.compile(r'"rule":\s*"([a-z0-9_]+)"')


def emitted() -> set:
    out = set()
    for p in ENGINE.rglob("*.py"):
        if p.name == "rule_catalog.py":
            continue
        out |= set(EMIT.findall(p.read_text()))
    return out


class Catalog(unittest.TestCase):
    def test_every_emitted_rule_is_catalogued(self):
        rules = emitted()
        self.assertGreater(len(rules), 60)                                   # the scan found the engine's rules (guards against a broken regex)
        missing = sorted(r for r in rules if RC.lookup(r) is None)
        self.assertEqual(missing, [])

    def test_dynamic_history_rules_resolve_for_every_pattern_class(self):
        for cls, _ in linuxart._PATTERNS:
            e = RC.lookup("history_" + cls)
            self.assertIsNotNone(e, cls)
            self.assertEqual(e["family"], "history_")

    def test_entries_are_complete_and_honest(self):
        for k, v in RC.CATALOG.items():
            self.assertIn(v["nature"], RC.NATURE_MEANING, k)
            for f in ("logic", "thresholds", "benign", "limits"):
                self.assertTrue(v.get(f), (k, f))
            if v["nature"] == "correlation":
                self.assertIn(v.get("link"), ("verified", "inferred"), k)
            else:
                self.assertNotIn("link", v, k)

    def test_only_exact_hash_correlations_are_verified(self):
        verified = sorted(k for k, v in RC.CATALOG.items() if v.get("link") == "verified")
        self.assertEqual(verified, ["amcache_hash_matches_executable", "deleted_file_matches_executable"])
        for k in verified:
            self.assertIn("exact hash", RC.CATALOG[k]["thresholds"])

    def test_unknown_rule_is_not_invented(self):
        self.assertIsNone(RC.lookup("no_such_rule"))


if __name__ == "__main__":
    unittest.main()
