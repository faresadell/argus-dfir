"""The symbol-closure digest of capabilities/dependencies.json: what it follows, what it ignores, what it rejects."""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests"))
import support  # noqa: E402,F401

from argus_core.analysis import depmanifest as dm  # noqa: E402

SRC = '''
import re
LIMIT = 5
PAT = re.compile("x")

def leaf(x):
    """doc"""
    return x + LIMIT   # comment

def mid(x):
    return leaf(x)

def top(x):
    return mid(PAT.match(x))

def unrelated():
    return 42

class K:
    def m(self):
        return mid(1)
'''


class Closure(unittest.TestCase):
    def names(self, roots, src=SRC):
        return set(dm.closure(src, roots))

    def test_follows_functions_constants_and_classes_transitively_and_nothing_else(self):
        self.assertEqual(self.names(["top"]), {"top", "mid", "leaf", "LIMIT", "PAT"})
        self.assertEqual(self.names(["K"]), {"K", "mid", "leaf", "LIMIT"})
        self.assertEqual(self.names(["unrelated"]), {"unrelated"})

    def test_a_missing_root_raises(self):
        with self.assertRaises(KeyError):
            dm.closure(SRC, ["nope"])

    def test_comments_and_formatting_are_ignored_but_code_and_docstrings_count(self):
        base = dm.closure(SRC, ["top"])
        self.assertEqual(base, dm.closure(SRC.replace("# comment", "# other   comment").replace("return mid(PAT", "return  mid( PAT"), ["top"]))
        self.assertNotEqual(base["leaf"], dm.closure(SRC.replace("x + LIMIT", "x - LIMIT"), ["top"])["leaf"])
        self.assertNotEqual(base["leaf"], dm.closure(SRC.replace('"""doc"""', '"""doc2"""'), ["top"])["leaf"])
        self.assertNotEqual(base["LIMIT"], dm.closure(SRC.replace("LIMIT = 5", "LIMIT = 6"), ["top"])["LIMIT"])

    def test_a_change_outside_the_closure_does_not_change_it(self):
        a = dm.closure(SRC, ["top"])
        b = dm.closure(SRC.replace("return 42", "return 43"), ["top"])
        self.assertEqual(a, b)


class Expand(unittest.TestCase):
    def test_shared_and_own_entries_are_merged(self):
        man = {"shared": {"files": ["a.py"], "symbols": [{"file": "n.py", "roots": ["X"]}]},
               "capabilities": {"c": {"files": ["b.py"], "symbols": [{"file": "n.py", "roots": ["Y"]}]}}}
        e = dm.expand(man, "c")
        self.assertEqual(sorted(e["files"]), ["a.py", "b.py"])
        self.assertEqual(len(e["symbols"]), 2)


class Validate(unittest.TestCase):
    def test_the_shipped_manifest_is_valid(self):
        import json
        man = json.loads((ROOT / "capabilities" / "dependencies.json").read_text())
        self.assertEqual(dm.validate(man, ROOT, sorted(man["capabilities"])), [])

    def test_missing_capability_file_root_and_unknown_capability_are_problems(self):
        import json
        man = json.loads((ROOT / "capabilities" / "dependencies.json").read_text())
        ids = sorted(man["capabilities"])
        self.assertTrue(dm.validate(man, ROOT, ids + ["extra.cap"]))
        bad = json.loads(json.dumps(man))
        bad["capabilities"][ids[0]]["files"].append("no/such/file.py")
        self.assertTrue([p for p in dm.validate(bad, ROOT, ids) if "no/such/file.py" in p])
        bad = json.loads(json.dumps(man))
        bad["capabilities"][ids[0]]["symbols"][0]["roots"].append("NoSuchRoot")
        self.assertTrue([p for p in dm.validate(bad, ROOT, ids) if "NoSuchRoot" in p])
        bad = json.loads(json.dumps(man))
        bad["capabilities"]["unknown.cap"] = {"files": [], "symbols": []}
        self.assertTrue([p for p in dm.validate(bad, ROOT, ids) if "unknown.cap" in p])


if __name__ == "__main__":
    unittest.main()
