#!/usr/bin/env python3
"""Probe the REAL tool environment against deploy/tools/manifest.json. Reports present/missing/version-mismatch per tool; never installs anything and
never treats a manifest entry as availability. Exit 0 normally; with --require ID[,ID] exit 1 if any named tool is not present at its pinned version."""
import argparse
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

MANIFEST = Path(__file__).resolve().parents[1] / "deploy" / "tools" / "manifest.json"


def probe(t: dict) -> dict:
    env = t.get("binary_env")                                    # a tool installed outside PATH (e.g. its own virtualenv) is located by its ARGUS_* variable
    exe = os.environ.get(env) if env and os.environ.get(env) else shutil.which(t["binary"])
    if not exe or not os.access(exe, os.X_OK):
        return {"id": t["id"], "status": "missing", "detail": f"{t['binary']} not on PATH" + (f" and {env} not set" if env else "")}
    try:
        p = subprocess.run([exe, *t["version_cmd"]], capture_output=True, text=True, timeout=15, stdin=subprocess.DEVNULL)
        out = (p.stdout + p.stderr).strip().splitlines()
        line = out[0][:200] if out else ""
    except (OSError, subprocess.SubprocessError) as e:
        return {"id": t["id"], "status": "broken", "detail": f"{type(e).__name__}"}
    pin = t.get("pinned_version")
    if pin and pin not in (p.stdout + p.stderr):
        return {"id": t["id"], "status": "version_mismatch", "detail": f"found '{line}', pinned {pin}", "path": exe}
    return {"id": t["id"], "status": "present", "detail": line, "path": exe}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--manifest", default=str(MANIFEST))
    ap.add_argument("--require", default="")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    m = json.loads(Path(a.manifest).read_text())
    rows = [{**probe(t), "argus_status": t["argus_status"], "scope": t["scope"], "license_status": t["license_status"]} for t in m["tools"]]
    if a.json:
        print(json.dumps(rows, indent=1))
    else:
        for r in rows:
            print(f"{r['id']:12} {r['status']:16} {r['argus_status']:10} license:{r['license_status']:9} {r['detail']}")
    need = {x for x in a.require.split(",") if x}
    bad = [r["id"] for r in rows if r["id"] in need and r["status"] != "present"]
    if need - {r["id"] for r in rows}:
        bad += sorted(need - {r["id"] for r in rows})
    if bad:
        print("REQUIRED BUT NOT PRESENT: " + ", ".join(bad), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
