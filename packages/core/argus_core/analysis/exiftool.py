"""ExifTool adapter (https://exiftool.org). Metadata extraction from images and PDFs.

The adapter never vendors ExifTool. It runs the user's installation: ARGUS_EXIFTOOL_PATH (a binary or the
`exiftool` Perl script) or `exiftool` on PATH. License: ExifTool is distributed under the Perl "Artistic or GPL"
terms as far as we know; this has NOT been legally verified here (docs/LICENSE_MATRIX.md keeps the verdict OPEN).
"""
from __future__ import annotations

import json
import os
import shutil
import tempfile
from typing import Optional

from ..errors import ToolUnavailableError
from .adapter import ObservationData, ParsedOutput, ToolAdapter, ToolInfo
from .runner import Limits, RunResult, run_isolated

MAX_OBSERVATIONS = 5000
MAX_VALUE_CHARS = 8192


def _locate() -> tuple:
    configured = os.environ.get("ARGUS_EXIFTOOL_PATH") or shutil.which("exiftool")
    if not configured:
        raise ToolUnavailableError("ExifTool is not installed (set ARGUS_EXIFTOOL_PATH or put exiftool on PATH)")
    path = os.path.realpath(configured)
    if not os.path.isfile(path):
        raise ToolUnavailableError(f"ExifTool path is not a file: {configured}")
    with open(path, "rb") as f:
        first = f.readline(256)
    if first.startswith(b"#!") and b"perl" in first:
        perl = shutil.which("perl")
        if not perl:
            raise ToolUnavailableError("ExifTool is a Perl script but perl is not installed")
        return path, (perl, path)
    if not os.access(path, os.X_OK):
        raise ToolUnavailableError(f"ExifTool is not executable: {path}")
    return path, (path,)


class ExifToolAdapter(ToolAdapter):
    name = "exiftool"
    adapter_version = "1"
    supported_kinds = frozenset({"jpeg", "png", "gif", "tiff", "webp", "pdf"})
    limits = Limits(timeout_s=60, cpu_s=60, memory_bytes=2 * 1024**3, max_output_bytes=16 * 1024**2)
    profile = "exiftool-metadata"
    license_note = "Perl Artistic/GPL as far as known; NOT legally verified (verdict OPEN)"

    def probe(self) -> ToolInfo:
        path, prefix = _locate()
        with tempfile.TemporaryDirectory(prefix="argus-probe-") as d:
            r = run_isolated([*prefix, "-ver"], cwd=d, limits=Limits(timeout_s=20, cpu_s=20))
        version = r.stdout.decode("utf-8", "replace").strip()
        if r.exit_code != 0 or not version or len(version) > 32 or not version.replace(".", "").isdigit():
            raise ToolUnavailableError(f"ExifTool did not report a version (exit={r.exit_code}, "
                                       f"stderr={r.stderr[:200]!r})")
        return ToolInfo(path, version, tuple(prefix))

    def build_argv(self, info: ToolInfo, input_path: str) -> list[str]:
        # -j JSON, -G1 family-1 group prefixes (File:, EXIF:, XMP-dc:...), -a keep duplicate tags, -struct structures.
        return [*info.argv_prefix, "-j", "-G1", "-a", "-struct", input_path]

    def parse(self, result: RunResult) -> ParsedOutput:
        try:
            doc = json.loads(result.stdout.decode("utf-8", "replace"))
            row = doc[0]
            if not isinstance(row, dict):
                raise TypeError("first element is not an object")
        except (ValueError, IndexError, TypeError, KeyError) as e:
            return ParsedOutput([], True, f"could not parse ExifTool JSON output: {type(e).__name__}: {e}")
        obs: list[ObservationData] = []
        truncated = False
        error = ""
        for key in sorted(k for k in row if k != "SourceFile"):
            if len(obs) >= MAX_OBSERVATIONS:
                truncated = True
                break
            value = row[key]
            text = json.dumps(value, ensure_ascii=False, sort_keys=True)
            if len(text) > MAX_VALUE_CHARS:
                text = json.dumps(text[:MAX_VALUE_CHARS] + f"...[truncated, {len(text)} chars]", ensure_ascii=False)
                truncated = True
            kind = "tool_message" if key.endswith(":Error") or key.endswith(":Warning") else "metadata"
            if key.endswith(":Error"):
                error = str(value)
            obs.append(ObservationData(kind, key, text))
        if not error and result.exit_code not in (0, None):
            error = f"exiftool exit code {result.exit_code}"
        return ParsedOutput(obs, bool(error), error, truncated)


def container_argv(self, input_path: str) -> list:
    """argv inside the rootfs built by sandbox.rootfs (fixed paths; the client never influences any of it)."""
    return ["/usr/bin/perl", "/opt/exiftool/exiftool", "-j", "-G1", "-a", "-struct", input_path]


def container_version_argv(self) -> list:
    return ["/usr/bin/perl", "/opt/exiftool/exiftool", "-ver"]


ExifToolAdapter.container_argv = container_argv
ExifToolAdapter.container_version_argv = container_version_argv
