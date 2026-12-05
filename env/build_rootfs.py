#!/usr/bin/env python3
"""Deterministic root filesystem of the ARGUS evidence environment (Phase 21). stdlib only; Linux with dpkg.

  build_rootfs.py lock  [--thirdparty-root D]        (maintainer, on the lock machine) resolve the package closure, hash every file, write env/rootfs.lock.json
  build_rootfs.py build --out DIR [--thirdparty-root D]  assemble DIR/rootfs.tar from files already installed; refuses unless the host matches the lock
  build_rootfs.py check-tar TAR                      sha256 of TAR must equal the lock's tar_sha256

What this establishes: the tar contains exactly the files the lock describes (per owner: package version + digest of its files), written with fixed
metadata (uid/gid 0, mtime 0, sorted, no setuid bits), so the same lock built twice gives the same bytes. What it does NOT establish: that the packages
are the ones an upstream archive publishes (nothing is downloaded or signature-checked here; dpkg's own file checks are the only authority), or that any test ran.
The image's own file list (/etc/argus-env/manifest.json, sha256 pinned in the lock) is what env/verify_env.py checks inside a container.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import tarfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
SPEC = HERE / "spec.json"
LOCK = HERE / "rootfs.lock.json"
MANIFEST_IN_IMAGE = "etc/argus-env/manifest.json"
DEFAULT_THIRDPARTY = "/home/claude/thirdparty"
STATIC_DIRS = {"key": 0o755, "envspec": 0o755, "proc": 0o755, "sys": 0o755, "dev": 0o755, "tmp": 0o1777, "work": 0o777, "repo": 0o755, "root": 0o700, "run": 0o755,
               "etc/argus-env": 0o755, "opt": 0o755}
STATIC_LINKS = {"bin": "usr/bin", "sbin": "usr/sbin", "lib": "usr/lib", "lib64": "usr/lib64", "usr/bin/python3": "python3.13"}
STATIC_FILES = {
    "etc/passwd": b"root:x:0:0:root:/root:/bin/sh\nnobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n",
    "etc/group": b"root:x:0:\nnogroup:x:65534:\n",
}


def canon(obj) -> bytes:
    return (json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n").encode()


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def load_spec() -> dict:
    return json.loads(SPEC.read_text())


def excluded(rel: str, spec: dict) -> bool:
    if any(rel == p.rstrip("/") or rel.startswith(p) for p in spec["exclude_prefixes"]):
        return True
    return any(part in spec["exclude_names"] for part in rel.split("/"))


def entry_for(host_path: str, rel: str, owner: str) -> dict | None:
    try:
        st = os.lstat(host_path)
    except FileNotFoundError:
        return None
    import stat as S
    if S.S_ISLNK(st.st_mode):
        return {"p": rel, "t": "l", "o": owner, "l": os.readlink(host_path)}
    if S.S_ISDIR(st.st_mode):
        return {"p": rel, "t": "d", "o": owner, "m": "0755"}
    if S.S_ISREG(st.st_mode):
        mode = st.st_mode & 0o777          # setuid/setgid/sticky are dropped on purpose
        return {"p": rel, "t": "f", "o": owner, "m": format(mode, "04o"), "h": sha256_file(host_path), "s": st.st_size}
    return None                            # devices, sockets, fifos are never part of the image


def dpkg_installed() -> dict:
    out = subprocess.run(["dpkg-query", "-W", "-f=${Package}\t${Version}\t${Architecture}\t${Status}\n"], check=True, capture_output=True, text=True).stdout
    res = {}
    for line in out.splitlines():
        name, ver, arch, status = line.split("\t")
        if status.endswith("installed"):
            res.setdefault(name, []).append((ver, arch))
    return res


def dpkg_file_owners() -> dict:
    """path -> package for every file listed by dpkg (usr-merge aware: both /lib/x and /usr/lib/x resolve)."""
    owners = {}
    for lst in Path("/var/lib/dpkg/info").glob("*.list"):
        pkg = lst.name[:-5]
        for line in lst.read_text(errors="replace").splitlines():
            owners.setdefault(line, pkg)
    return owners


def pkg_files(pkg: str) -> list:
    lst = Path("/var/lib/dpkg/info")
    cands = [lst / f"{pkg}.list"] + sorted(lst.glob(f"{pkg}:*.list"))
    for c in cands:
        if c.exists():
            return [l for l in c.read_text(errors="replace").splitlines() if l.startswith("/")]
    raise SystemExit(f"FAIL: package {pkg} has no dpkg file list")


def pkg_version(installed: dict, pkg: str) -> tuple:
    base = pkg.split(":")[0]
    if base not in installed:
        raise SystemExit(f"FAIL: package {base} is not installed on this machine")
    vers = installed[base]
    if len(vers) != 1:
        raise SystemExit(f"FAIL: package {base} is installed in several architectures {vers}")
    return vers[0]


def is_elf(path: str) -> bool:
    try:
        with open(path, "rb") as f:
            return f.read(4) == b"\x7fELF"
    except OSError:
        return False


def ldd_paths(host_path: str) -> list:
    r = subprocess.run(["ldd", host_path], capture_output=True, text=True, env={"PATH": "/usr/bin:/bin", "LD_LIBRARY_PATH": ""})
    out = []
    for line in r.stdout.splitlines():
        m = re.match(r"\s*(?:\S+\s+=>\s+)?(/\S+)\s+\(0x", line)
        if m:
            out.append(m.group(1))
        elif "not found" in line:
            raise SystemExit(f"FAIL: {host_path} needs a library that is not installed: {line.strip()}")
    return out


def normalise_owner_lookup(owners: dict, path: str):
    for cand in (path, os.path.join(os.path.realpath(os.path.dirname(path)), os.path.basename(path)), "/usr" + path):
        if cand in owners:
            return cand, owners[cand]
    return None, None


def collect_package(pkg: str, spec: dict) -> list:
    ents = []
    for host in pkg_files(pkg):
        rel = host.lstrip("/")
        if excluded(rel, spec):
            continue
        e = entry_for(host, rel, "pkg:" + pkg.split(":")[0])
        if e:
            ents.append(e)
    return ents


def tp_host_root(cfg: dict, tp_root: str) -> Path:
    """Where a non-package component lives on the lock machine: an absolute path (abs_root) or a directory under --thirdparty-root."""
    return Path(cfg["abs_root"]) if "abs_root" in cfg else Path(tp_root) / cfg["root"]


def collect_thirdparty(name: str, cfg: dict, tp_root: str, spec: dict) -> list:
    root = tp_host_root(cfg, tp_root)
    if not root.is_dir():
        raise SystemExit(f"FAIL: {root} does not exist (use --thirdparty-root)")
    ents = []
    for dirpath, dirs, files in os.walk(root, followlinks=False):
        dirs.sort()
        rel_dir = os.path.relpath(dirpath, root)
        dest_dir = cfg["dest"] if rel_dir == "." else f"{cfg['dest']}/{rel_dir}"
        if any(part in spec["exclude_names"] for part in dest_dir.split("/")):
            dirs[:] = []
            continue
        for n in sorted(files + [d for d in dirs if os.path.islink(os.path.join(dirpath, d))]):
            e = entry_for(os.path.join(dirpath, n), f"{dest_dir}/{n}", "thirdparty:" + name)
            if e:
                ents.append(e)
    return ents


def add_parents_and_static(entries: dict) -> None:
    for rel in list(entries):
        parts = rel.split("/")[:-1]
        for i in range(1, len(parts) + 1):
            d = "/".join(parts[:i])
            if d not in entries:
                entries[d] = {"p": d, "t": "d", "o": "dirs", "m": "0755"}
    for d, mode in STATIC_DIRS.items():
        parts = d.split("/")
        for i in range(1, len(parts) + 1):
            dd = "/".join(parts[:i])
            entries.setdefault(dd, {"p": dd, "t": "d", "o": "static", "m": "0755"})
        entries[d] = {"p": d, "t": "d", "o": "static", "m": format(mode, "04o")}
    for n, tgt in STATIC_LINKS.items():
        entries[n] = {"p": n, "t": "l", "o": "static", "l": tgt}
    for n, data in STATIC_FILES.items():
        entries[n] = {"p": n, "t": "f", "o": "static", "m": "0644", "h": hashlib.sha256(data).hexdigest(), "s": len(data)}
    for e in entries.values():
        if e["t"] == "d" and e["o"] == "dirs":
            e["m"] = "0755"


def dangling(entries: dict, allowed: list) -> list:
    def resolve(path: str, depth=0):
        if depth > 40:
            return None
        parts, cur = [p for p in path.split("/") if p and p != "."], []
        i = 0
        while i < len(parts):
            p = parts[i]
            if p == "..":
                if cur:
                    cur.pop()
                i += 1
                continue
            cur.append(p)
            e = entries.get("/".join(cur))
            if e and e["t"] == "l":
                tgt = e["l"]
                base = [] if tgt.startswith("/") else cur[:-1]
                rest = parts[i + 1:]
                return resolve("/".join(base + tgt.split("/") + rest) if not tgt.startswith("/") else "/".join(tgt.split("/") + rest), depth + 1)
            i += 1
        return "/".join(cur)
    bad = []
    for rel, e in entries.items():
        if e["t"] != "l" or rel in allowed:
            continue
        tgt = e["l"]
        target_path = tgt if tgt.startswith("/") else "/".join(rel.split("/")[:-1] + [tgt])
        res = resolve(target_path)
        if res is None or (res not in entries and res != ""):
            bad.append(f"{rel} -> {tgt}")
    return sorted(bad)


def assemble(spec: dict, packages: list, tp_root: str) -> dict:
    """packages: list of dpkg package names (without arch). Returns {rel: entry}."""
    entries = {}
    for pkg in packages:
        for e in collect_package(pkg, spec):
            old = entries.get(e["p"])
            if old:
                if old["t"] == "d" and e["t"] == "d":
                    continue
                if {k: v for k, v in old.items() if k != "o"} != {k: v for k, v in e.items() if k != "o"}:
                    raise SystemExit(f"FAIL: {e['p']} is provided by two packages with different content ({old['o']}, {e['o']})")
                continue
            entries[e["p"]] = e
    for name, cfg in spec["thirdparty"].items():
        for e in collect_thirdparty(name, cfg, tp_root, spec):
            entries[e["p"]] = e
    add_parents_and_static(entries)
    return entries


def resolve_closure(spec: dict, tp_root: str):
    installed = dpkg_installed()
    owners = dpkg_file_owners()
    packages = sorted(set(spec["seed_packages"]))
    while True:
        entries = assemble(spec, packages, tp_root)
        host_of = {rel: ("/" + rel) for rel, e in entries.items() if e["o"].startswith("pkg:")}
        for rel, e in entries.items():
            if e["o"].startswith("thirdparty:"):
                name = e["o"].split(":")[1]
                host_of[rel] = str(tp_host_root(spec["thirdparty"][name], tp_root) / rel[len(spec["thirdparty"][name]["dest"]) + 1:])
        have = set(packages)
        included_hosts = {os.path.realpath(h) for r, h in host_of.items() if entries[r]["o"].startswith("thirdparty:")}
        need = {}
        for rel, e in entries.items():
            if e["t"] != "f":
                continue
            hp = host_of.get(rel)
            if hp and is_elf(hp):
                for lib in ldd_paths(hp):
                    if os.path.realpath(lib) in included_hosts:
                        continue        # a library shipped inside an included third-party component (e.g. Pillow's wheel libraries)
                    cand, pkg = normalise_owner_lookup(owners, lib)
                    if pkg is None:
                        raise SystemExit(f"FAIL: library {lib} needed by {rel} is not owned by any package")
                    pkg = pkg.split(":")[0]
                    if pkg not in have:
                        need[pkg] = rel
        if not need:
            return packages, entries, installed
        packages = sorted(have | set(need))


def owner_digests(entries: dict, installed: dict) -> dict:
    by = {}
    for e in entries.values():
        if e["t"] != "d":
            by.setdefault(e["o"], []).append(e)
    res = {}
    for o, es in sorted(by.items()):
        es.sort(key=lambda x: x["p"])
        rec = {"files": len(es), "digest": hashlib.sha256(canon(es)).hexdigest()}
        if o.startswith("pkg:"):
            ver, arch = installed[o[4:]][0]
            rec.update(version=ver, arch=arch)
        res[o] = rec
    return res


def manifest_bytes(entries: dict) -> bytes:
    return canon([entries[k] for k in sorted(entries)])


def write_tar(entries: dict, spec: dict, tp_root: str, dest: Path) -> str:
    man = manifest_bytes(entries)
    h = hashlib.sha256()
    with open(dest, "wb") as raw:
        class Tee(io.RawIOBase):
            def writable(self): return True
            def write(self, b):
                h.update(b)
                raw.write(b)
                return len(b)
        with tarfile.open(fileobj=Tee(), mode="w|", format=tarfile.GNU_FORMAT) as tf:
            allp = dict(entries)
            allp[MANIFEST_IN_IMAGE] = {"p": MANIFEST_IN_IMAGE, "t": "f", "o": "static", "m": "0644", "s": len(man)}
            for rel in sorted(allp):
                e = allp[rel]
                ti = tarfile.TarInfo(rel)
                ti.uid = ti.gid = 0
                ti.uname = ti.gname = ""
                ti.mtime = 0
                if e["t"] == "d":
                    ti.type, ti.mode = tarfile.DIRTYPE, int(e["m"], 8)
                    tf.addfile(ti)
                elif e["t"] == "l":
                    ti.type, ti.linkname, ti.mode = tarfile.SYMTYPE, e["l"], 0o777
                    tf.addfile(ti)
                else:
                    ti.type, ti.mode, ti.size = tarfile.REGTYPE, int(e["m"], 8), e["s"]
                    if rel == MANIFEST_IN_IMAGE:
                        tf.addfile(ti, io.BytesIO(man))
                    elif rel in STATIC_FILES:
                        tf.addfile(ti, io.BytesIO(STATIC_FILES[rel]))
                    else:
                        o = e["o"]
                        if o.startswith("thirdparty:"):
                            cfg = spec["thirdparty"][o.split(":")[1]]
                            host = str(tp_host_root(cfg, tp_root) / rel[len(cfg["dest"]) + 1:])
                        else:
                            host = "/" + rel
                        with open(host, "rb") as f:
                            tf.addfile(ti, f)
    return h.hexdigest()


def tp_source_hashes(spec: dict, tp_root: str) -> dict:
    res = {}
    for name, cfg in spec["thirdparty"].items():
        rec = {"source_note": cfg["source"]}
        if "version" in cfg:
            rec["version"] = cfg["version"]
        if "source_tarball" in cfg:
            p = Path(tp_root) / cfg["source_tarball"]
            rec["source_tarball_sha256"] = sha256_file(str(p)) if p.is_file() else None
        res[name] = rec
    return res


def build_lock_document(tp_root: str) -> tuple:
    spec = load_spec()
    packages, entries, installed = resolve_closure(spec, tp_root)
    bad = dangling(entries, spec["allowed_dangling_symlinks"])
    if bad:
        raise SystemExit("FAIL: dangling symlinks in the rootfs:\n  " + "\n  ".join(bad[:40]))
    tools = {}
    observed = json.loads((HERE.parent / "capabilities" / "evidence.json").read_text())["environment"]["observed_tool_versions"]
    for t, cfg in spec["tools"].items():
        e = entries.get(cfg["path"])
        if not e or e["t"] != "f":
            raise SystemExit(f"FAIL: tool {t} ({cfg['path']}) is not a regular file in the rootfs")
        tools[t] = {"path": cfg["path"], "sha256": e["h"], "role": cfg["role"], "owner": e["o"],
                    "expected_version": (observed.get(t) or {}).get("version")}
        if not tools[t]["expected_version"]:
            raise SystemExit(f"FAIL: capabilities/evidence.json records no version for {t}; refusing to lock an unpinned tool")
    doc = {
        "schema": 1,
        "note": "generated by env/build_rootfs.py lock; never hand-edited. Pins what the evidence environment contains; it does not prove any test ran.",
        "spec_sha256": hashlib.sha256(SPEC.read_bytes()).hexdigest(),
        "dockerfile_sha256": hashlib.sha256((HERE / "Dockerfile").read_bytes()).hexdigest(),
        "owners": owner_digests(entries, installed),
        "packages": packages,
        "thirdparty": tp_source_hashes(spec, tp_root),
        "tools": tools,
        "manifest_sha256": hashlib.sha256(manifest_bytes(entries)).hexdigest(),
        "entries": len(entries),
    }
    return doc, entries, spec


def cmd_lock(a) -> int:
    doc, entries, spec = build_lock_document(a.thirdparty_root)
    tmp = Path(os.environ.get("TMPDIR", "/tmp")) / "argus-rootfs-lock.tar"
    doc["tar_sha256"] = write_tar(entries, spec, a.thirdparty_root, tmp)
    doc["tar_size"] = tmp.stat().st_size
    tmp.unlink()
    LOCK.write_bytes(canon(doc))
    print(f"lock written: {LOCK} packages={len(doc['packages'])} entries={doc['entries']} tar_sha256={doc['tar_sha256']}")
    return 0


def cmd_build(a) -> int:
    lock = json.loads(LOCK.read_text())
    spec = load_spec()
    if hashlib.sha256(SPEC.read_bytes()).hexdigest() != lock["spec_sha256"]:
        print("FAIL: env/spec.json differs from the one the lock was made from; re-lock (maintainer) and review", file=sys.stderr)
        return 3
    if hashlib.sha256((HERE / "Dockerfile").read_bytes()).hexdigest() != lock["dockerfile_sha256"]:
        print("FAIL: env/Dockerfile differs from the one the lock was made from (image environment variables are part of the pinned environment)", file=sys.stderr)
        return 3
    installed = dpkg_installed()
    entries = assemble(spec, [p for p in lock["packages"]], a.thirdparty_root)
    problems = []
    now = owner_digests(entries, installed)
    for o in sorted(set(now) | set(lock["owners"])):
        if now.get(o) != lock["owners"].get(o):
            problems.append(f"{o}: lock={lock['owners'].get(o)} host={now.get(o)}")
    if problems:
        print("FAIL: this machine does not match env/rootfs.lock.json; nothing was built:", file=sys.stderr)
        for p in problems:
            print("  " + p, file=sys.stderr)
        return 3
    for name, rec in tp_source_hashes(spec, a.thirdparty_root).items():
        if rec.get("source_tarball_sha256") != lock["thirdparty"][name].get("source_tarball_sha256"):
            print(f"FAIL: source tarball hash of {name} differs from the lock", file=sys.stderr)
            return 3
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    tar = out / "rootfs.tar"
    digest = write_tar(entries, spec, a.thirdparty_root, tar)
    if digest != lock["tar_sha256"]:
        rej = out / "rootfs.tar.REJECTED"
        tar.rename(rej)
        print(f"FAIL: rootfs.tar sha256 {digest} != lock {lock['tar_sha256']} (file kept as {rej.name}); the content matched per owner, so the difference is in metadata or ordering", file=sys.stderr)
        return 3
    print(f"rootfs.tar sha256={digest} (matches the lock)")
    return 0


def cmd_check_tar(a) -> int:
    lock = json.loads(LOCK.read_text())
    d = sha256_file(a.tar)
    ok = d == lock["tar_sha256"]
    print(f"{'OK' if ok else 'MISMATCH'}: {a.tar} sha256={d} lock={lock['tar_sha256']}")
    return 0 if ok else 3


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    for n, fn in (("lock", cmd_lock), ("build", cmd_build)):
        p = sub.add_parser(n)
        p.add_argument("--thirdparty-root", default=os.environ.get("ARGUS_THIRDPARTY_ROOT", DEFAULT_THIRDPARTY))
        if n == "build":
            p.add_argument("--out", required=True)
        p.set_defaults(fn=fn)
    p = sub.add_parser("check-tar")
    p.add_argument("tar")
    p.set_defaults(fn=cmd_check_tar)
    a = ap.parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
