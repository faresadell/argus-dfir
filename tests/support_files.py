"""Real (synthetic) files for analysis tests, produced with PIL / reportlab. They are test data, never evidence.
`require_exiftool()` skips (loudly) when ExifTool is not installed: the adapter is then NOT exercised."""
from __future__ import annotations

import io
import os
import shutil
import unittest
from pathlib import Path

import support  # noqa: F401  (sys.path)

THIRD_PARTY_EXIFTOOL = Path("/home/claude/thirdparty/exiftool/exiftool")


def exiftool_path():
    p = os.environ.get("ARGUS_EXIFTOOL_PATH")
    if p and os.path.isfile(p):
        return p
    if shutil.which("exiftool"):
        return shutil.which("exiftool")
    if THIRD_PARTY_EXIFTOOL.is_file():
        return str(THIRD_PARTY_EXIFTOOL)
    return None


def require_exiftool() -> str:
    p = exiftool_path()
    if p is None or not shutil.which("perl") and not os.access(p, os.X_OK):
        raise unittest.SkipTest("ExifTool NOT available (set ARGUS_EXIFTOOL_PATH): adapter tests were NOT run")
    os.environ["ARGUS_EXIFTOOL_PATH"] = p
    from argus_core.analysis.runner import network_isolation_available
    if not network_isolation_available():
        raise unittest.SkipTest("network isolation (unshare --net) NOT available: runner tests were NOT run")
    return p


def make_jpeg(path: Path, *, comment: str = "", make: str = "", size=(16, 12)) -> Path:
    from PIL import Image
    im = Image.new("RGB", size, (120, 30, 200))
    exif = Image.Exif()
    if make:
        exif[0x010F] = make  # Make
    buf = io.BytesIO()
    im.save(buf, "JPEG", exif=exif.tobytes() if make else b"", comment=comment.encode() if comment else b"")
    path.write_bytes(buf.getvalue())
    return path


def make_png(path: Path, size=(10, 10)) -> Path:
    from PIL import Image
    Image.new("RGB", size, (1, 2, 3)).save(path, "PNG")
    return path


def make_pdf(path: Path, title="Synthetic PDF", author="Synthetic Author") -> Path:
    from reportlab.pdfgen import canvas
    c = canvas.Canvas(str(path))
    c.setTitle(title)
    c.setAuthor(author)
    c.drawString(72, 720, "ARGUS-SYNTHETIC-TEST-DATA")
    c.save()
    return path


def make_info_pdf(path: Path, info: dict) -> Path:
    """A minimal, valid, byte-for-byte REPRODUCIBLE PDF whose Info dictionary holds exactly `info` (raw PDF string text, e.g.
    {"CreationDate": "D:20240501100000+02'00'"}). Written by hand so the date strings reach the tool exactly as given."""
    objs = [b"<< /Type /Catalog /Pages 2 0 R >>", b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 100] >>"]
    objs.append(("<< " + " ".join(f"/{k} ({v})" for k, v in info.items()) + " >>").encode("latin-1"))
    out = bytearray(b"%PDF-1.4\n")
    offs = []
    for i, o in enumerate(objs, 1):
        offs.append(len(out))
        out += f"{i} 0 obj\n".encode() + o + b"\nendobj\n"
    xref = len(out)
    out += f"xref\n0 {len(objs) + 1}\n".encode() + b"0000000000 65535 f \n"
    for o in offs:
        out += f"{o:010d} 00000 n \n".encode()
    out += f"trailer\n<< /Size {len(objs) + 1} /Root 1 0 R /Info 4 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode()
    path.write_bytes(bytes(out))
    return path


def qpdf_path():
    p = os.environ.get("ARGUS_QPDF_PATH")
    if p and os.path.isfile(p):
        return p
    return shutil.which("qpdf")


def require_qpdf() -> str:
    """The path of the real qpdf. Skips LOUDLY when it is missing, unless ARGUS_REQUIRE_QPDF=1 (CI), which turns the skip into a failure."""
    p = qpdf_path()
    if p is None:
        msg = "qpdf is NOT installed (set ARGUS_QPDF_PATH): tests of the real qpdf integration were NOT run"
        if os.environ.get("ARGUS_REQUIRE_QPDF") == "1":
            raise AssertionError(msg)
        raise unittest.SkipTest(msg)
    os.environ["ARGUS_QPDF_PATH"] = p
    from argus_core.analysis.runner import network_isolation_available
    if not network_isolation_available():
        raise unittest.SkipTest("network isolation (unshare --net) NOT available: runner tests were NOT run")
    return p


# ---- Sleuth Kit (Phase 10) -------------------------------------------------------------------------------------------------------------
THIRD_PARTY_FLS = Path("/home/claude/thirdparty/tsk/bin/fls")


def fls_path():
    p = os.environ.get("ARGUS_FLS_PATH")
    if p and os.path.isfile(p):
        return p
    if shutil.which("fls"):
        return shutil.which("fls")
    if THIRD_PARTY_FLS.is_file():
        return str(THIRD_PARTY_FLS)
    return None


THIRD_PARTY_MMLS = THIRD_PARTY_FLS.parent / "mmls"


def mmls_path():
    p = os.environ.get("ARGUS_MMLS_PATH")
    if p and os.path.isfile(p):
        return p
    if shutil.which("mmls"):
        return shutil.which("mmls")
    if THIRD_PARTY_MMLS.is_file():
        return str(THIRD_PARTY_MMLS)
    return None


def require_mmls() -> str:
    """The path of the real `mmls`. Skips LOUDLY when missing, unless ARGUS_REQUIRE_FLS=1 (CI) which turns the skip into a failure."""
    p = mmls_path()
    if p is None:
        msg = "mmls (The Sleuth Kit) is NOT installed (set ARGUS_MMLS_PATH): tests of the real mmls integration were NOT run"
        if os.environ.get("ARGUS_REQUIRE_FLS") == "1":
            raise AssertionError(msg)
        raise unittest.SkipTest(msg)
    os.environ["ARGUS_MMLS_PATH"] = p
    from argus_core.analysis.runner import network_isolation_available
    if not network_isolation_available():
        raise unittest.SkipTest("network isolation (unshare --net) NOT available: runner tests were NOT run")
    return p


def require_fls() -> str:
    """The path of the real `fls` (Sleuth Kit). Skips LOUDLY when missing, unless ARGUS_REQUIRE_FLS=1 (CI) which turns the skip into a failure."""
    p = fls_path()
    if p is None:
        msg = "fls (The Sleuth Kit) is NOT installed (set ARGUS_FLS_PATH): tests of the real Sleuth Kit integration were NOT run"
        if os.environ.get("ARGUS_REQUIRE_FLS") == "1":
            raise AssertionError(msg)
        raise unittest.SkipTest(msg)
    os.environ["ARGUS_FLS_PATH"] = p
    from argus_core.analysis.runner import network_isolation_available
    if not network_isolation_available():
        raise unittest.SkipTest("network isolation (unshare --net) NOT available: runner tests were NOT run")
    return p


def require_ext_tools() -> None:
    for t in ("mke2fs", "debugfs"):
        if shutil.which(t) is None and not os.path.exists(f"/usr/sbin/{t}"):
            msg = f"{t} (e2fsprogs) is NOT installed: real ext4 images cannot be built, tests were NOT run"
            if os.environ.get("ARGUS_REQUIRE_FLS") == "1":
                raise AssertionError(msg)
            raise unittest.SkipTest(msg)


EXT_FAKE_TIME = 1714600000          # 2024-05-01T22:26:40Z: every inode/superblock time that mke2fs/debugfs would take from the clock
BASE_FILES = {                       # path -> (content, mtime/atime epoch)
    "docs/a.txt": (b"hello\n", 1714557600),
    "big.bin": (b"x" * 5000, 1714557600),
    "odd|name dir/b.txt": (b"world\n", 1714557600),
}


def make_ext_image(path: Path, files=None, *, delete=(), links=None, size="2M", inodes=None, fstype="ext4", rmdir=(), reuse=None) -> Path:
    """A REAL ext4 image built by the system mke2fs/debugfs (no journal, 1 KiB blocks, fixed UUID and hash seed, E2FSPROGS_FAKE_TIME), so the
    same inputs give the same bytes. `files`: {relative path: (content, epoch seconds used as atime and mtime)}; `delete`: paths removed with
    debugfs after creation (their inodes stay, unallocated); `links`: {name: target}. ctime is set explicitly with debugfs because mke2fs -d
    stamps it with the real clock (observed), which would make the image non-reproducible."""
    import subprocess
    import tempfile
    require_ext_tools()
    files = BASE_FILES if files is None else files
    env = {**os.environ, "E2FSPROGS_FAKE_TIME": str(EXT_FAKE_TIME), "PATH": os.environ.get("PATH", "") + ":/usr/sbin:/sbin"}
    with tempfile.TemporaryDirectory(prefix="argus-ext-src-") as d:
        src = Path(d) / "src"
        src.mkdir()
        paths = []
        for rel, (content, ts) in files.items():
            p = src / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(content)
            paths.append((p, ts, rel))
        for name, target in (links or {}).items():
            os.symlink(target, src / name)
        for p, ts, rel in paths:
            os.utime(p, (ts, ts))
        for name in (links or {}):
            os.utime(src / name, (EXT_FAKE_TIME - 3600, EXT_FAKE_TIME - 3600), follow_symlinks=False)
        # mke2fs -d copies mode, uid and gid from the host files: pin them, or the bytes depend on who builds the image and their umask
        # (found when the builders ran as a non-root user with umask 002; the fixtures were recorded as root, umask 022).
        for dirpath, _dirs, fnames in os.walk(src):
            os.chmod(dirpath, 0o755)
            for fn in fnames:
                if not os.path.islink(os.path.join(dirpath, fn)):
                    os.chmod(os.path.join(dirpath, fn), 0o644)
        for dirpath, _dirs, _f in os.walk(src):
            os.utime(dirpath, (EXT_FAKE_TIME - 7200, EXT_FAKE_TIME - 7200))
        if path.exists():
            path.unlink()
        extra = ["-N", str(inodes)] if inodes else []
        # metadata_csum_seed is off explicitly: e2fsprogs 1.47.2 (Ubuntu 26.04) turns it on by default and 1.47.0 does not, which changed
        # every recorded image's bytes. With it pinned off both versions write identical images (verified in ubuntu:24.04-era 1.47.0 and 26.04).
        subprocess.run(["mke2fs", "-q", "-F", "-t", fstype, "-b", "1024", *extra, "-U", "11111111-2222-3333-4444-555555555555",
                        "-E", "hash_seed=11111111-2222-3333-4444-555555555555,root_owner=0:0", "-O", ",".join((["^has_journal"] if fstype != "ext3" else []) + ["^metadata_csum_seed"]), "-d", str(src), str(path), size],
                       check=True, env=env, capture_output=True)
        cmds = []
        every = [rel for _p, _t, rel in paths] + list((links or {}))
        dirs = {str(Path(r).parent) for r in every if str(Path(r).parent) != "."}
        # inodes are allocated 11 (lost+found), 12, 13, ... in a fixed order; addressing by number also works for names debugfs cannot quote
        for n in range(11, 11 + 1 + len(every) + len(dirs)):
            cmds.append(f"sif <{n}> ctime @{EXT_FAKE_TIME}")
            cmds.append(f"sif <{n}> uid 0")
            cmds.append(f"sif <{n}> gid 0")
        for name in (links or {}):        # reading a symlink moves its atime on the host (observed), so pin it
            cmds.append(f'sif "/{name}" atime @{EXT_FAKE_TIME - 3600}')
        for rel in delete:
            cmds.append(f'rm "/{rel}"')
        for rel in rmdir:                       # Phase 13: after the deletes, so a directory can be emptied first
            cmds.append(f'rmdir "/{rel}"')
        for i, (rel, content) in enumerate((reuse or {}).items()):   # Phase 13: new files written AFTER the deletes (debugfs reuses the freed inodes)
            host = Path(d) / f"reuse{i}"
            host.write_bytes(content)
            os.chmod(host, 0o644)
            cmds.append(f'write {host} "/{rel}"')
            cmds.append(f'sif "/{rel}" uid 0')
            cmds.append(f'sif "/{rel}" gid 0')
        script = Path(d) / "cmds"
        script.write_text("\n".join(cmds) + "\n")
        subprocess.run(["debugfs", "-w", "-f", str(script), str(path)], check=True, env=env, capture_output=True)
    return path
