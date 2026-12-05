"""Purpose-built minimal root filesystem for the ExifTool profile (no distro image, no shell, no package manager).

Contents: perl, the shared libraries it needs (from ldd), perl's @INC directories, the ExifTool script and its lib/
tree, and empty mount points. Nothing else: no /etc/passwd, no /bin/sh, no coreutils, no credentials.

`tree_digest` hashes the whole tree (paths, types, modes, file contents, symlink targets) so the exact filesystem a
run used is recorded in provenance and re-checked when the worker starts. The digest sits in MANIFEST.json beside
the tree: it detects accidental change and tampering by an actor who can edit the tree but not the manifest and the
recorded provenance; an actor who can rewrite both is outside what this check covers (the rootfs directory must be
root-owned and not writable by the worker's service account in deployment).
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
import subprocess
from pathlib import Path
from typing import Optional

from ..errors import ToolUnavailableError, ValidationError

MANIFEST = "MANIFEST.json"
FORMAT = 1
MOUNT_POINTS = ("proc", "dev", "tmp", "work", "input", "sys")
EXIFTOOL_DIR = "opt/exiftool"


def tree_digest(root: Path) -> tuple[str, int]:
    root = Path(root)
    h = hashlib.sha256()
    n = 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        d = Path(dirpath)
        rel = d.relative_to(root).as_posix()
        st = os.lstat(d)
        h.update(f"D\0{rel}\0{stat.S_IMODE(st.st_mode):o}\n".encode())
        for name in sorted(filenames + [x for x in dirnames if os.path.islink(d / x)]):
            p = d / name
            r = p.relative_to(root).as_posix()
            st = os.lstat(p)
            n += 1
            if stat.S_ISLNK(st.st_mode):
                h.update(f"L\0{r}\0{os.readlink(p)}\n".encode())
            elif stat.S_ISREG(st.st_mode):
                fh = hashlib.sha256()
                with open(p, "rb") as f:
                    for blk in iter(lambda: f.read(1 << 20), b""):
                        fh.update(blk)
                h.update(f"F\0{r}\0{stat.S_IMODE(st.st_mode):o}\0{st.st_size}\0{fh.hexdigest()}\n".encode())
            else:
                raise ValidationError(f"unexpected file type in rootfs: {r}")
    return h.hexdigest(), n


def _copy(src: str, dest_root: Path, seen: set) -> None:
    """Copy `src` (following symlink chains) to the same absolute path under dest_root, recreating symlinks."""
    cur = src
    for _ in range(40):
        if cur in seen:
            return
        seen.add(cur)
        target = dest_root / cur.lstrip("/")
        target.parent.mkdir(parents=True, exist_ok=True)
        if os.path.islink(cur):
            link = os.readlink(cur)
            if target.is_symlink() or target.exists():
                target.unlink()
            os.symlink(link, target)
            cur = os.path.normpath(os.path.join(os.path.dirname(cur), link))
            continue
        shutil.copyfile(cur, target)
        os.chmod(target, 0o755 if os.access(cur, os.X_OK) else 0o644)
        return
    raise ValidationError(f"symlink loop while copying {src}")


def _ldd(binary: str) -> list[str]:
    out = subprocess.run(["ldd", binary], capture_output=True, text=True, timeout=30)
    libs = []
    for line in out.stdout.splitlines():
        parts = line.split()
        for tok in parts:
            if tok.startswith("/") and os.path.exists(tok):
                libs.append(tok)
    return libs


def _perl_inc(perl: str) -> list[str]:
    out = subprocess.run([perl, "-e", 'print join("\\n", @INC)'], capture_output=True, text=True, timeout=30)
    return [d for d in out.stdout.splitlines() if d.startswith("/") and os.path.isdir(d)]


def build_exiftool_rootfs(dest: Path, exiftool_script: str, extra_tools: Optional[dict] = None) -> dict:
    """Build `dest` (must not exist). `exiftool_script` is the ExifTool Perl script; its sibling `lib/` is copied.
    Returns the manifest (also written to dest/../MANIFEST.json is NOT done: it is written to dest.parent/MANIFEST.json
    by the caller via `write_manifest`)."""
    dest = Path(dest)
    if dest.exists():
        raise ValidationError(f"rootfs destination already exists: {dest}")
    perl = shutil.which("perl")
    if not perl:
        raise ToolUnavailableError("perl is not installed; cannot build the ExifTool rootfs")
    script = os.path.realpath(exiftool_script)
    if not os.path.isfile(script):
        raise ToolUnavailableError(f"ExifTool script not found: {exiftool_script}")
    lib = os.path.join(os.path.dirname(script), "lib")
    inc = _perl_inc(perl)
    dest.mkdir(parents=True)
    seen: set = set()
    real_perl = os.path.realpath(perl)
    _copy(perl, dest, seen)
    for lib_path in _ldd(real_perl):
        _copy(lib_path, dest, seen)
    for d in inc:
        for dp, dn, fn in os.walk(d, followlinks=False):
            for f in fn:
                p = os.path.join(dp, f)
                if os.path.islink(p) or os.path.isfile(p):
                    _copy(p, dest, seen)
    et = dest / EXIFTOOL_DIR
    et.mkdir(parents=True)
    shutil.copyfile(script, et / "exiftool")
    os.chmod(et / "exiftool", 0o755)
    if os.path.isdir(lib):
        shutil.copytree(lib, et / "lib", symlinks=False)
    else:
        # distribution package: the Image::ExifTool modules live in perl's @INC and were copied above
        if not any((dest / d.lstrip("/") / "Image" / "ExifTool.pm").exists() for d in inc):
            raise ToolUnavailableError("Image::ExifTool modules not found next to the script or in perl's @INC")
    tools = {}
    for tname, tpath in sorted((extra_tools or {}).items()):
        # additional native tools (e.g. qpdf): the binary goes to /opt/<name>/<name>, its shared libraries to their usual absolute paths
        if not tname.isidentifier() or tname == "exiftool":
            raise ValidationError(f"bad tool name for the rootfs: {tname!r}")
        real = os.path.realpath(tpath)
        if not os.path.isfile(real) or not os.access(real, os.X_OK):
            raise ToolUnavailableError(f"{tname} is not an executable file: {tpath}")
        (dest / "opt" / tname).mkdir(parents=True, exist_ok=True)
        shutil.copyfile(real, dest / "opt" / tname / tname)
        os.chmod(dest / "opt" / tname / tname, 0o755)
        for lib_path in _ldd(real):
            _copy(lib_path, dest, seen)
        with open(real, "rb") as f:
            tools[tname] = {"source_binary_sha256": hashlib.sha256(f.read()).hexdigest()}
    for root, dirs, files in os.walk(dest):
        os.chmod(root, 0o755)
        for f in files:
            p = Path(root) / f
            if not p.is_symlink():
                os.chmod(p, 0o755 if os.access(p, os.X_OK) else 0o644)
    for m in MOUNT_POINTS:
        (dest / m).mkdir(exist_ok=True)
        os.chmod(dest / m, 0o755)
    for r, d, f in os.walk(dest):
        for x in d + f:
            try:
                os.chown(Path(r) / x, 0, 0, follow_symlinks=False)
            except PermissionError:
                pass
    digest, n = tree_digest(dest)
    ver = subprocess.run([real_perl, "-e", 'print $^V'], capture_output=True, text=True).stdout
    return {"format": FORMAT, "profile": "exiftool", "rootfs_sha256": digest, "entries": n, "perl": ver,
            "contains_shell": False, "extra_tools": tools}


def write_manifest(base: Path, manifest: dict) -> None:
    p = Path(base) / MANIFEST
    p.write_text(json.dumps(manifest, indent=1, sort_keys=True) + "\n")
    os.chmod(p, 0o644)


def verify_rootfs(base: Path) -> tuple[bool, str, str]:
    """(ok, rootfs_sha256, reason). `base` holds MANIFEST.json and rootfs/."""
    base = Path(base)
    try:
        m = json.loads((base / MANIFEST).read_text())
        recorded = m["rootfs_sha256"]
    except (OSError, ValueError, KeyError) as e:
        return False, "", f"rootfs manifest unreadable: {type(e).__name__}"
    if not (base / "rootfs").is_dir():
        return False, "", "rootfs directory missing"
    try:
        actual, _ = tree_digest(base / "rootfs")
    except (OSError, ValidationError) as e:
        return False, "", f"rootfs unreadable: {e}"
    if actual != recorded:
        return False, actual, "rootfs digest does not match its manifest (tree was modified)"
    return True, actual, ""
