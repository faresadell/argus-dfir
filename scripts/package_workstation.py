#!/usr/bin/env python3
"""Build the Ravnir Workstation bundle for THIS machine's platform (run it on Windows, macOS or Linux; CI runs it on each).

  python scripts/package_workstation.py            ->  dist/workstation/ravnir-workstation-<version>-<platform>.(zip|tar.gz) + .sha256

The bundle is self-contained: nothing has to be installed on the examiner's machine.
  python/   a relocatable CPython (python-build-standalone, pinned by version and SHA-256 below)
  lib/      the Python dependencies, binary wheels only (no build step runs), installed by that interpreter
  app/      the Ravnir packages and data (playbooks, hunts, collectors, Sigma/YARA baselines), same layout as the container image
  web/      the production build of the console (Next.js standalone; build it on the same platform: it holds native modules)
  node/     the Node.js runtime that ran the build (official build, checked for the platform)
  bin/      the launcher (ravnir_workstation.py) and its wrapper; ravnir-workstation.cmd at the top on Windows
  MANIFEST.json, SHA256SUMS, README.txt
NOT included: third-party analysis tools (The Sleuth Kit, capa, FLOSS, ExifTool, qpdf, Volatility 3, tshark). The bundle is UNSIGNED:
code signing (Authenticode, Apple Developer ID + notarisation) uses the owner's certificates at the final release step.

Needs: network access to github.com (the Python runtime) and PyPI (wheels), node on PATH (or ARGUS_NODE_BIN), and apps/web built
(npm ci && npm run build) on this platform."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PBS_RELEASE = "20261215"
PBS_PYTHON = "3.12.16"
PBS_URL = "https://github.com/astral-sh/python-build-standalone/releases/download/{rel}/cpython-{ver}+{rel}-{triple}-install_only.tar.gz"
# platform -> (python-build-standalone triple, SHA-256 of its install_only archive, node process.platform, node process.arch)
TARGETS = {
    "linux-x86_64": ("x86_64-unknown-linux-gnu", "bcf13b51a5db1de95ae4e72498c0d46f14dd79a7fee55b58cb7f4166687b9093", "linux", "x64"),
    "windows-x86_64": ("x86_64-pc-windows-msvc", "b5bd28026facbca690b9bd546d98e638a1fa9351298de0896f0d31073c4e7a81", "win32", "x64"),
    "macos-arm64": ("aarch64-apple-darwin", "8f49cf65aeaf5f9e412ba809c8fd298bdd062e51995dcbe68fc566d70495ead4", "darwin", "arm64"),
    "macos-x86_64": ("x86_64-apple-darwin", "b97d29d167d50b9e266b853edfcf8a2ff7923fb063cdf72c7e8f62e4ea9fc2f6", "darwin", "x64"),
}
NOT_INCLUDED = ["The Sleuth Kit", "capa", "FLOSS", "ExifTool", "qpdf", "Volatility 3", "tshark"]
ISOLATION = {
    "linux": "third-party tools are confined with the host kernel's Landlock and seccomp where available; the result of every run records "
             "what was enforced",
    "macos": "macOS has no confinement backend in Ravnir: third-party tools run with resource limits only and need network isolation "
             "(unshare), which macOS lacks, so they are refused by default; in-process parsers run",
    "windows": "Windows has no confinement backend in Ravnir: third-party tools are never started (fail closed); in-process parsers run",
}


def host_target() -> str:
    m = platform.machine().lower()
    arch = {"amd64": "x86_64", "x86_64": "x86_64", "arm64": "arm64", "aarch64": "arm64"}.get(m, m)
    osname = {"win32": "windows", "darwin": "macos"}.get(sys.platform, "linux" if sys.platform.startswith("linux") else sys.platform)
    t = f"{osname}-{arch}"
    if t not in TARGETS:
        raise SystemExit(f"unsupported build platform {t}; supported: {', '.join(TARGETS)}")
    return t


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def fetch_python(target: str, cache: Path, local: "str | None") -> Path:
    triple, digest = TARGETS[target][:2]
    if local:
        p = Path(local)
    else:
        url = PBS_URL.format(rel=PBS_RELEASE, ver=PBS_PYTHON, triple=triple)
        p = cache / url.rsplit("/", 1)[1]
        if not p.exists() or sha256(p) != digest:
            cache.mkdir(parents=True, exist_ok=True)
            with urllib.request.urlopen(url, timeout=300) as r, open(p, "wb") as f:
                shutil.copyfileobj(r, f)
    got = sha256(p)
    if got != digest:
        raise SystemExit(f"the Python runtime archive does not match its pinned SHA-256 ({got}); refusing to bundle it")
    return p


def copy_app(b: Path) -> None:
    app = b / "app"
    (app / "packages" / "client").mkdir(parents=True)
    (app / "services").mkdir()
    (app / "deploy").mkdir()
    ign = shutil.ignore_patterns("__pycache__", "*.pyc", "build", "*.egg-info")
    shutil.copytree(ROOT / "packages" / "core", app / "packages" / "core", ignore=ign)
    shutil.copytree(ROOT / "packages" / "client" / "argus_client", app / "packages" / "client" / "argus_client", ignore=ign)
    for s in ("api", "runner"):
        shutil.copytree(ROOT / "services" / s, app / "services" / s, ignore=ign)
    shutil.copytree(ROOT / "capabilities", app / "capabilities", ignore=ign)
    for d in ("sigma", "yara", "playbooks", "hunts", "collectors"):
        shutil.copytree(ROOT / "deploy" / d, app / "deploy" / d, ignore=ign)


def copy_web(b: Path, node: str, target: str) -> str:
    sa = ROOT / "apps" / "web" / ".next" / "standalone"
    if not (sa / "server.js").is_file():
        raise SystemExit("build the console first: cd apps/web && npm ci && npm run build")
    want_plat, want_arch = TARGETS[target][2:]
    r = subprocess.run([node, "-p", "process.platform + ' ' + process.arch + ' ' + process.version"], capture_output=True, text=True, check=True)
    plat, arch, version = r.stdout.split()
    if (plat, arch) != (want_plat, want_arch):
        raise SystemExit(f"node is {plat}/{arch}, the bundle needs {want_plat}/{want_arch}")
    shutil.copytree(sa, b / "web", symlinks=False)
    shutil.rmtree(b / "web" / ".next" / "static", ignore_errors=True)
    shutil.copytree(ROOT / "apps" / "web" / ".next" / "static", b / "web" / ".next" / "static")
    if (ROOT / "apps" / "web" / "public").is_dir():
        shutil.copytree(ROOT / "apps" / "web" / "public", b / "web" / "public", dirs_exist_ok=True)
    nb = Path(shutil.which(node) or node).resolve()
    if target.startswith("windows"):
        (b / "node").mkdir()
        shutil.copy2(nb, b / "node" / "node.exe")
        lic = nb.parent / "LICENSE"
    else:
        (b / "node" / "bin").mkdir(parents=True)
        shutil.copy2(nb, b / "node" / "bin" / "node")
        lic = nb.parent.parent / "LICENSE"
    if lic.is_file():
        shutil.copy2(lic, b / "node" / "LICENSE")
    return version


def bundle_python(b: Path, archive: Path, target: str) -> Path:
    with tarfile.open(archive) as tf:
        tf.extractall(b, filter="tar")                          # the archive's top folder is python/
    exe = b / "python" / ("python.exe" if target.startswith("windows") else "bin/python3")
    if not exe.exists():
        raise SystemExit(f"the Python runtime archive has no {exe.relative_to(b)}")
    return exe


def install_deps(exe: Path, b: Path) -> list:
    reqs = []
    for r in ("core", "api", "auth", "reporting"):
        reqs += ["-r", str(ROOT / "requirements" / f"{r}.txt")]
    subprocess.run([str(exe), "-I", "-m", "pip", "install", "--quiet", "--disable-pip-version-check", "--root-user-action=ignore", "--no-compile", "--only-binary=:all:",
                    "--target", str(b / "lib"), *reqs], check=True)
    shutil.rmtree(b / "lib" / "bin", ignore_errors=True)
    r = subprocess.run([str(exe), "-I", "-c", "import sys; from importlib.metadata import distributions as d; "
                        "print('\\n'.join(sorted(f\"{x.metadata['Name']}=={x.version}\" for x in d(path=[sys.argv[1]]))))", str(b / "lib")],
                       capture_output=True, text=True, check=True)
    return r.stdout.split()


def add_launcher(b: Path, target: str) -> None:
    (b / "bin").mkdir(exist_ok=True)
    shutil.copy2(ROOT / "deploy" / "workstation" / "ravnir_workstation.py", b / "bin" / "ravnir_workstation.py")
    osname = target.split("-")[0]
    shutil.copy2(ROOT / "deploy" / "workstation" / f"README-{osname}.txt", b / "README.txt")
    guides = b / "docs"
    guides.mkdir(exist_ok=True)
    for name in ("QUICKSTART_AR.md", "ASSISTANT.md", "DIRECTOR.md", "WORKSTATION.md"):
        shutil.copy2(ROOT / "docs" / name, guides / name)
    if osname == "windows":
        (b / "ravnir-workstation.cmd").write_text('@echo off\r\n"%~dp0python\\python.exe" -I "%~dp0bin\\ravnir_workstation.py" %*\r\n',
                                                 encoding="ascii", newline="")
    else:
        w = b / "bin" / "ravnir-workstation"
        w.write_text('#!/bin/sh\n# Ravnir Workstation launcher: runs the bundled Python, nothing from the system.\n'
                     'HERE="$(cd "$(dirname "$0")" && pwd -P)"\nexec "$HERE/../python/bin/python3" -I "$HERE/ravnir_workstation.py" "$@"\n',
                     encoding="ascii", newline="\n")
        w.chmod(0o755)


def write_sums(b: Path) -> None:
    lines = []
    for p in sorted(x for x in b.rglob("*") if x.is_file() and not x.is_symlink() and x.name != "SHA256SUMS"):
        lines.append(f"{sha256(p)}  ./{p.relative_to(b).as_posix()}")
    (b / "SHA256SUMS").write_text("\n".join(lines) + "\n", encoding="ascii", newline="\n")


def pack(b: Path, out: Path, target: str) -> Path:
    if target.startswith("windows"):
        dest = out / f"{b.name}.zip"
        with zipfile.ZipFile(dest, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as z:
            for p in sorted(b.rglob("*")):
                if p.is_file():
                    z.write(p, f"{b.name}/{p.relative_to(b).as_posix()}")
        return dest
    dest = out / f"{b.name}.tar.gz"

    def norm(ti: tarfile.TarInfo) -> tarfile.TarInfo:
        ti.uid = ti.gid = 0
        ti.uname = ti.gname = ""
        if ti.isdir() or (ti.isfile() and ti.mode & 0o111):
            ti.mode = 0o755
        elif ti.isfile():
            ti.mode = 0o644
        return ti
    with tarfile.open(dest, "w:gz", compresslevel=6) as tf:
        tf.add(b, arcname=b.name, filter=norm)
    return dest


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--python-archive", help="a local copy of the pinned python-build-standalone archive (its SHA-256 is still checked)")
    ap.add_argument("--version", default=os.environ.get("ARGUS_VERSION"))
    a = ap.parse_args()
    target = host_target()
    version = a.version or (subprocess.run(["git", "-C", str(ROOT), "describe", "--tags", "--always", "--dirty"], capture_output=True,
                                           text=True).stdout.strip() or "dev")
    rev = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip() or "unknown"
    node = os.environ.get("ARGUS_NODE_BIN") or shutil.which("node")
    if not node:
        raise SystemExit("node was not found (set ARGUS_NODE_BIN)")
    out = ROOT / "dist" / "workstation"
    name = f"ravnir-workstation-{version}-{target}"
    b = out / name
    shutil.rmtree(b, ignore_errors=True)
    for ext in (".zip", ".tar.gz"):
        (out / (name + ext)).unlink(missing_ok=True)
    b.mkdir(parents=True)
    archive = fetch_python(target, Path(tempfile.gettempdir()) / "ravnir-pbs-cache", a.python_archive)
    exe = bundle_python(b, archive, target)
    deps = install_deps(exe, b)
    copy_app(b)
    node_version = copy_web(b, node, target)
    add_launcher(b, target)
    m = {"product": "Ravnir Workstation", "version": version, "platform": target, "source_revision": rev,
         "python": {"version": PBS_PYTHON, "build": f"python-build-standalone {PBS_RELEASE}", "archive_sha256": TARGETS[target][1]},
         "node": node_version, "python_dependencies": deps, "signed": False, "not_included": NOT_INCLUDED,
         "isolation": ISOLATION[target.split("-")[0]]}
    (b / "MANIFEST.json").write_text(json.dumps(m, indent=1) + "\n", encoding="utf-8", newline="\n")
    write_sums(b)
    dest = pack(b, out, target)
    Path(str(dest) + ".sha256").write_text(f"{sha256(dest)}  {dest.name}\n", encoding="ascii", newline="\n")
    print(json.dumps({"bundle": str(dest), "bytes": dest.stat().st_size, "platform": target}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
