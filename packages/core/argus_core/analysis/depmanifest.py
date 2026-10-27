"""Explicit per-capability source-dependency manifest (`capabilities/dependencies.json`) and its digests. BUILD/TEST-TIME ONLY (never imported by the
API, worker or sandbox).

Two kinds of entry, both deterministic:
  * `files`   whole-file digest (sha256 of the bytes). Conservative: any edit, even a comment, changes it.
  * `symbols` closure digest for a SHARED module that several capabilities use only in part (graph/normalize.py, analysis/sleuthkit.py): starting from
              the named root definitions (classes/functions/constants), every module-level definition of the SAME file that they reference by name is
              included, recursively; the digest is over `ast.dump` of those definitions (comments and formatting are ignored, docstrings and code count).
A capability's `dependencies` component is the mapping entry -> digest, so a stale capability names the exact entry that changed.

What this does NOT cover (documented in docs/spec/CAPABILITY_REGISTRY.md): the Python standard library and installed packages; code reached only through
dynamic dispatch or `getattr` by string; the worker, the sandbox and the OS tool binaries (the mapped tests run the host tool, not the worker); modules
that were not executed by the verification test (`tests/integration/test_capability_dependency_trace.py` compares executed code with this manifest, so only paths
those inputs reach are demonstrated). `errors.py` exception classes carry no behaviour and are not tracked.
"""
from __future__ import annotations

import ast
import hashlib
import json
from pathlib import Path

PKG = "packages/core/argus_core/"


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _defs(tree: ast.Module) -> dict:
    """module-level name -> list of defining nodes (functions, classes, assignments)."""
    out: dict = {}
    for n in tree.body:
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            out.setdefault(n.name, []).append(n)
        elif isinstance(n, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
            tg = n.targets if isinstance(n, ast.Assign) else [n.target]
            for t in tg:
                for x in ast.walk(t):
                    if isinstance(x, ast.Name):
                        out.setdefault(x.id, []).append(n)
    return out


def closure(source: str, roots: list) -> dict:
    """{name: ast.dump text} for the roots and every same-module definition they (transitively) reference. Raises KeyError for a missing root."""
    tree = ast.parse(source)
    defs = _defs(tree)
    todo, seen = list(roots), {}
    while todo:
        name = todo.pop()
        if name in seen:
            continue
        if name not in defs:
            raise KeyError(name)
        seen[name] = [ast.dump(n) for n in defs[name]]
        for n in defs[name]:
            for x in ast.walk(n):
                if isinstance(x, ast.Name) and x.id in defs and x.id not in seen:
                    todo.append(x.id)
    return seen


def symbol_names(source: str, roots: list) -> set:
    return set(closure(source, roots))


def entry_digests(root: Path, spec: dict) -> dict:
    out = {}
    for rel in spec.get("files", []):
        p = root / rel
        out[f"file:{rel}"] = sha(p.read_bytes()) if p.is_file() else "missing"
    for s in spec.get("symbols", []):
        p = root / s["file"]
        key = f"symbols:{s['file']}[{','.join(sorted(s['roots']))}]"
        try:
            out[key] = sha(json.dumps(closure(p.read_text(), s["roots"]), sort_keys=True).encode())
        except (OSError, KeyError, SyntaxError):
            out[key] = "missing"
    return out


def expand(manifest: dict, cid: str) -> dict:
    """The capability's effective spec = shared entries + its own."""
    c = manifest["capabilities"][cid]
    sh = manifest.get("shared", {})
    return {"files": sorted(set(sh.get("files", [])) | set(c.get("files", []))),
            "symbols": list(sh.get("symbols", [])) + list(c.get("symbols", []))}


def dependencies(root: Path, manifest: dict, cid: str) -> dict:
    return entry_digests(root, expand(manifest, cid))


def validate(manifest: dict, root: Path, capability_ids: list) -> list:
    p = []
    if manifest.get("schema") != 1 or not isinstance(manifest.get("capabilities"), dict):
        return ["dependencies.json: unexpected structure or schema"]
    for cid in capability_ids:
        if cid not in manifest["capabilities"]:
            p.append(f"dependencies.json: no entry for {cid}")
            continue
        spec = expand(manifest, cid)
        for rel in spec["files"]:
            if not (root / rel).is_file():
                p.append(f"{cid}: dependency file {rel} does not exist")
        for s in spec["symbols"]:
            try:
                closure((root / s["file"]).read_text(), s["roots"])
            except (OSError, SyntaxError) as e:
                p.append(f"{cid}: cannot analyse {s['file']} ({type(e).__name__})")
            except KeyError as e:
                p.append(f"{cid}: root {e.args[0]!r} not defined in {s['file']}")
    for cid in manifest["capabilities"]:
        if cid not in capability_ids:
            p.append(f"dependencies.json: entry {cid} is not a registered capability")
    return p
