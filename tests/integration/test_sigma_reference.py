"""REFERENCE comparison: the ARGUS Sigma evaluator vs pySigma's SQLite backend (test-only oracle in its own virtualenv, tests/tools/sigma_oracle.py) over
events generated from every SigmaHQ Windows rule (positives from each selection's own values, one negative per field). The detection logic must agree
on EVERY compared rule; any disagreement fails with the rule and the event. Skipped (NOT passed) unless the oracle and the rule checkout are given:
    ARGUS_SIGMA_ORACLE_PYTHON=<venv with pysigma==2.3.0, pysigma-backend-sqlite==2.3.0>/bin/python
    ARGUS_SIGMA_REFERENCE_RULES=<SigmaHQ checkout>/rules/windows"""
import os
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import sigma_differential as D  # noqa: E402

PY, RULES = os.environ.get("ARGUS_SIGMA_ORACLE_PYTHON"), os.environ.get("ARGUS_SIGMA_REFERENCE_RULES")
# Reference conversion errors that are limitations of the ORACLE (its SQLite backend needs a full-text column for keyword rules): such rules are
# not compared, and are listed rather than counted as agreement. (A field no event carries is added as NULL by the oracle and IS compared.)
ORACLE_LIMITS = ("Keyword search requires fulltext_field",)


@unittest.skipUnless(PY and RULES, "pySigma oracle / SigmaHQ rules not configured: NOT run")
class Reference(unittest.TestCase):
    def test_argus_and_reference_agree_on_every_compared_rule(self):
        r = D.run(Path(RULES), PY)
        self.assertGreater(r["rules_compared"], 2000)
        self.assertGreater(r["reference_matches"], 1000)                     # the generated positives really match: the comparison is not vacuous
        self.assertEqual(r["disagreements"], [], f"{len(r['disagreements'])} disagreement(s), first: {r['disagreements'][:2]}")
        unexplained = {k: v for k, v in r["reference_errors"].items() if not any(x in v for x in ORACLE_LIMITS)}
        self.assertEqual(unexplained, {})
        print(f"\n[sigma reference] compared {r['rules_compared']}, agree {r['rules_agree']}, reference matches {r['reference_matches']}, "
              f"ARGUS refused {len(r['refused_by_argus'])}, oracle could not convert {len(r['reference_errors'])}", file=sys.stderr)


if __name__ == "__main__":
    unittest.main()
