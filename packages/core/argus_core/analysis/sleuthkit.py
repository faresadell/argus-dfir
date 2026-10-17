"""The Sleuth Kit `fls` adapter (Phase 10): lists the directory tree of ONE raw ext2/3/4 filesystem image, allocated and deleted entries,
with the four filesystem timestamps, without mounting anything.

Command (explicit argv, no shell, filesystem type forced so auto-detection cannot choose another driver):
    fls -f ext -r -p -m / <image>
`-m /` prints the "body file" format: `MD5|name|inode|mode_as_string|UID|GID|size|atime|mtime|ctime|crtime` (times are epoch seconds). Facts about
that format that were observed with the real tool (tests/fixtures/sleuthkit) and drive the parser:
  * the name can contain `|` (a file really named `odd|name dir` was listed), so each line is split from the RIGHT: the nine trailing
    fields are fixed and only the head (`MD5|name`) is split on its first `|`;
  * the MD5 column is `0` because no hashing was requested; anything else is treated as malformed;
  * control characters in names are printed by TSK as `^` (lossy, cannot be undone); names that are not valid UTF-8 are printed as raw bytes;
  * unallocated entries get the suffix ` (deleted)` appended to the name, symlinks ` -> target`; an allocated entry whose own name happens to end
    the same way cannot be told apart (documented limitation, surfaced as `deleted_marker`, never as a verified state);
  * a time of 0 means "not recorded by this filesystem" (e.g. crtime on ext2/3); a genuine 1970-01-01 is indistinguishable and is omitted;
  * a truncated image can still list a partial tree with exit code 0 (fls does not report it) - see docs/spec/ANALYSIS.md.
The parser REJECTS the whole output (run `failed`) on any line that does not fit the format; it never skips a line silently.

Persisted observations (kind `metadata`): `fls:entry:<n>` one JSON object per entry, `fls:summary`, and `fls:warnings` (kind tool_message).
The complete raw stdout is kept by the worker as the run's raw output. The adapter never vendors Sleuth Kit; it runs the `fls` named by
ARGUS_FLS_PATH or found on PATH. Licence: see docs/LICENSE_MATRIX.md (mixed, per component; `fls` is run as a separate process).
"""
from __future__ import annotations

import json
import os
import re
import shutil
import tempfile

from ..errors import ToolUnavailableError
from .adapter import ObservationData, ParsedOutput, ToolAdapter, ToolInfo
from .runner import Limits, RunResult, run_isolated

MAX_ENTRIES = 10000
MAX_VALUE_CHARS = 8192
_VERSION = re.compile(r"^The Sleuth Kit ver (\d+\.\d+\.\d+)\s*$")
_MODE = re.compile(r"^[a-zA-Z\-]/[a-zA-Z\-]{10}$")
_INT = re.compile(r"^\d{1,20}$")
_SIGNED = re.compile(r"^-?\d{1,20}$")
_DELETED = (" (deleted-realloc)", " (deleted)")
TYPES = {"r": "file", "d": "directory", "l": "symlink", "V": "virtual"}
TIME_FIELDS = ("atime", "mtime", "ctime", "crtime")


def _locate() -> str:
    configured = os.environ.get("ARGUS_FLS_PATH") or shutil.which("fls")
    if not configured:
        raise ToolUnavailableError("fls (The Sleuth Kit) is not installed (set ARGUS_FLS_PATH or put fls on PATH)")
    path = os.path.realpath(configured)
    if not os.path.isfile(path) or not os.access(path, os.X_OK):
        raise ToolUnavailableError(f"fls path is not an executable file: {configured}")
    return path


def parse_version(stdout: bytes) -> str:
    """`fls -V` prints 'The Sleuth Kit ver X.Y.Z'."""
    first = stdout.decode("utf-8", "replace").splitlines()[0] if stdout.strip() else ""
    m = _VERSION.match(first.strip())
    return m.group(1) if m else ""


class BodyFileError(ValueError):
    pass


def parse_line(raw: bytes) -> dict:
    """One body-file line (without newline) -> entry dict. Raises BodyFileError. Pure function, used by the adapter and the tests."""
    parts = raw.rsplit(b"|", 9)
    if len(parts) != 10:
        raise BodyFileError("fewer than 11 fields")
    head, inode, mode, uid, gid, size, atime, mtime, ctime, crtime = parts
    md5, sep, name_b = head.partition(b"|")
    if not sep or md5 != b"0":
        raise BodyFileError("MD5 column is not 0 (no hashing was requested)")
    try:
        fields = [x.decode("ascii") for x in (inode, mode, uid, gid, size, atime, mtime, ctime, crtime)]
    except UnicodeDecodeError:
        raise BodyFileError("non-ASCII in a numeric field") from None
    inode_s, mode_s, uid_s, gid_s, size_s, *times = fields
    if not (_INT.match(inode_s) and _MODE.match(mode_s) and _INT.match(uid_s) and _INT.match(gid_s) and _INT.match(size_s)
            and all(_SIGNED.match(t) for t in times)):
        raise BodyFileError("a fixed field has an unexpected format")
    entry: dict = {"inode": int(inode_s), "mode": mode_s, "type": TYPES.get(mode_s[0], "other"), "uid": int(uid_s), "gid": int(gid_s),
                   "size": int(size_s)}
    for k, t in zip(TIME_FIELDS, times):
        v = int(t)
        if abs(v) > 2**40:
            raise BodyFileError(f"{k} out of range")
        if v != 0:
            entry[k] = v                                   # 0 = not recorded: omitted, never replaced by a value
    try:
        name = name_b.decode("utf-8")
        entry["name_encoding"] = "utf-8"
    except UnicodeDecodeError:
        name = name_b.decode("utf-8", "backslashreplace")
        entry["name_encoding"] = "invalid_utf8_escaped"
    printed = name
    deleted = False
    for suf in _DELETED:
        if name.endswith(suf):
            name, deleted = name[: -len(suf)], True
            break
    if deleted:
        entry["deleted_marker"] = True
    if entry["type"] == "symlink" and name.count(" -> ") == 1:
        name, entry["link_target"] = name.split(" -> ")
    elif entry["type"] == "symlink" and " -> " in name:
        entry["link_ambiguous"] = True
    if not name.startswith("/"):
        raise BodyFileError("path does not start with /")
    entry["path"] = name
    if name != printed:
        entry["printed_name"] = printed                   # exactly what TSK printed, kept because the suffix/target split is an interpretation
    return entry


class SleuthKitFlsAdapter(ToolAdapter):
    name = "sleuthkit"
    adapter_version = "1"
    supported_kinds = frozenset({"ext_fs"})
    limits = Limits(timeout_s=120, cpu_s=120, memory_bytes=2 * 1024**3, max_output_bytes=64 * 1024**2)
    profile = "sleuthkit-fls"
    license_note = "mixed per component (Apache-2.0 / CPL / IBM PL / GPLv2); run as a separate process; see docs/LICENSE_MATRIX.md"

    ARGS = ("-f", "ext", "-r", "-p", "-m", "/")

    def probe(self) -> ToolInfo:
        path = _locate()
        with tempfile.TemporaryDirectory(prefix="argus-probe-") as d:
            r = run_isolated([path, "-V"], cwd=d, limits=Limits(timeout_s=20, cpu_s=20))
        version = parse_version(r.stdout)
        if r.exit_code != 0 or not version:
            raise ToolUnavailableError(f"fls did not report a version (exit={r.exit_code}, stderr={r.stderr[:200]!r})")
        return ToolInfo(path, version, (path,))

    def build_argv(self, info: ToolInfo, input_path: str) -> list[str]:
        return [*info.argv_prefix, *self.ARGS, input_path]

    def container_argv(self, input_path: str) -> list:
        return ["/opt/fls/fls", *self.ARGS, input_path]

    def container_version_argv(self) -> list:
        return ["/opt/fls/fls", "-V"]

    @staticmethod
    def parse_version(stdout: bytes) -> str:
        return parse_version(stdout)

    def parse(self, result: RunResult) -> ParsedOutput:
        warn = result.stderr.decode("utf-8", "replace").strip()
        if result.exit_code != 0:
            return ParsedOutput([], True, f"fls exit code {result.exit_code}: {warn[:300]}")
        data = result.stdout
        if not data.strip():
            return ParsedOutput([], True, "fls printed no entries (an empty listing is not a valid result for a filesystem)")
        if not data.endswith(b"\n"):
            return ParsedOutput([], True, "fls output does not end with a newline (cut off)")
        out: list[ObservationData] = []
        truncated = False
        n = 0
        for lineno, raw in enumerate(data.split(b"\n")[:-1], 1):
            try:
                entry = parse_line(raw)
            except BodyFileError as e:
                return ParsedOutput([], True, f"fls line {lineno} rejected: {e}")
            if n >= MAX_ENTRIES:
                truncated = True
                continue                                  # keep validating the remaining lines, record none
            n += 1
            text = json.dumps(entry, ensure_ascii=False, sort_keys=True)
            if len(text) > MAX_VALUE_CHARS:
                return ParsedOutput([], True, f"fls line {lineno}: entry larger than {MAX_VALUE_CHARS} characters")
            out.append(ObservationData("metadata", f"fls:entry:{n:06d}", text))
        out.append(ObservationData("metadata", "fls:summary", json.dumps({"entries_recorded": n, "truncated": truncated, "filesystem": "ext"},
                                                                          sort_keys=True)))
        if warn:
            out.append(ObservationData("tool_message", "fls:warnings", json.dumps(warn[:MAX_VALUE_CHARS], ensure_ascii=False)))
        return ParsedOutput(out, False, "", truncated)
