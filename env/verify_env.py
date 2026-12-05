#!/usr/bin/env python3
"""Runs INSIDE the evidence container (Phase 21): checks that the container filesystem is exactly the one env/rootfs.lock.json pins. stdlib only.

  verify_env.py --lock /repo/env/rootfs.lock.json [--root /]

Checks (all must pass, else exit 1 and nothing is claimed): (1) sha256 of /etc/argus-env/manifest.json equals the lock's manifest_sha256;
(2) every manifest entry exists with the same type, mode, link target and sha256; (3) no file, directory or link exists that the manifest does not list
(outside the mount points and the files the container runtime injects); (4) the six tools are the files the lock names, by sha256.
This is tamper DETECTION of the image contents against the lock. It does not prove the lock is the right content, and it proves nothing about tests.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import stat
import sys

SKIP_TOP = {"proc", "sys", "dev", "tmp", "work", "repo", "envspec", "key", "run"}      # mount points / runtime scratch
RUNTIME_FILES = {"etc/hostname", "etc/hosts", "etc/resolv.conf", "etc/mtab", ".dockerenv"}
MANIFEST = "etc/argus-env/manifest.json"


def sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for c in iter(lambda: f.read(1 << 20), b""):
            h.update(c)
    return h.hexdigest()


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--lock", required=True)
    ap.add_argument("--root", default="/")
    a = ap.parse_args(argv)
    root = a.root
    lock = json.load(open(a.lock))
    problems = []
    mpath = os.path.join(root, MANIFEST)
    if not os.path.isfile(mpath):
        print("FAIL: image manifest missing", file=sys.stderr)
        return 1
    raw = open(mpath, "rb").read()
    if hashlib.sha256(raw).hexdigest() != lock["manifest_sha256"]:
        print("FAIL: image manifest sha256 differs from the lock", file=sys.stderr)
        return 1
    manifest = json.loads(raw)
    listed = {e["p"]: e for e in manifest}
    for rel, e in listed.items():
        p = os.path.join(root, rel)
        try:
            st = os.lstat(p)
        except FileNotFoundError:
            problems.append(f"missing: {rel}")
            continue
        if e["t"] == "l":
            if not stat.S_ISLNK(st.st_mode) or os.readlink(p) != e["l"]:
                problems.append(f"link differs: {rel}")
        elif e["t"] == "d":
            if not stat.S_ISDIR(st.st_mode) or stat.S_IMODE(st.st_mode) != int(e["m"], 8) & 0o777:
                if not (stat.S_ISDIR(st.st_mode) and rel in SKIP_TOP):
                    problems.append(f"directory differs: {rel}")
        else:
            if not stat.S_ISREG(st.st_mode) or stat.S_IMODE(st.st_mode) != int(e["m"], 8) or st.st_size != e["s"] or sha(p) != e["h"]:
                problems.append(f"file differs: {rel}")
    for dirpath, dirs, files in os.walk(root, followlinks=False):
        rel_dir = os.path.relpath(dirpath, root)
        rel_dir = "" if rel_dir == "." else rel_dir
        if rel_dir == "":
            dirs[:] = sorted(d for d in dirs if d not in SKIP_TOP)
        for n in sorted(files + [d for d in dirs if os.path.islink(os.path.join(dirpath, d))]):
            rel = f"{rel_dir}/{n}" if rel_dir else n
            if rel not in listed and rel not in RUNTIME_FILES and rel != MANIFEST:
                problems.append(f"unlisted file: {rel}")
        for d in dirs:
            rel = f"{rel_dir}/{d}" if rel_dir else d
            if rel not in listed and not os.path.islink(os.path.join(dirpath, d)):
                problems.append(f"unlisted directory: {rel}")
    for t, rec in sorted(lock["tools"].items()):
        p = os.path.join(root, rec["path"])
        if not os.path.isfile(p) or sha(p) != rec["sha256"]:
            problems.append(f"tool {t} differs from the lock: {rec['path']}")
    if problems:
        print(f"FAIL: container filesystem does not match the lock ({len(problems)} problems)", file=sys.stderr)
        for p in problems[:50]:
            print("  " + p, file=sys.stderr)
        return 1
    print(f"ENV VERIFIED: {len(listed)} entries match the lock; 6 tools by sha256 (this does NOT prove that any test ran)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
