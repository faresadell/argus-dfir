"""qpdf adapter (https://qpdf.sourceforge.io). Structure of PDF files, read as qpdf's own JSON (`qpdf --json --json-key=qpdf`).

Why qpdf: it reports the Info dictionary and trailer entries as the RAW PDF objects. In particular the date strings are returned exactly as
written in the file (`D:20240501100000+02'00'`), so whether the file STATED a time-zone offset is preserved. Tools that pre-render dates
(poppler's pdfinfo prints a date without any zone as if it were UTC) lose exactly the information the graph needs to stay honest.

Persisted observations (kind `metadata`, value = the JSON value qpdf printed, verbatim):
  qpdf:pdfversion, qpdf:maxobjectid         from qpdf's header block
  Info:<Key>                                every key of the document information dictionary the trailer's /Info points to
  Trailer:<Key>                             every trailer key (/Root, /Info, /Size, /ID, /Encrypt, ...) as qpdf printed it
Everything else qpdf prints (all other objects) is NOT turned into observations; the complete raw output is kept by the worker as the run's
raw output. Warnings qpdf prints on stderr become one `tool_message` observation (exit code 3 = "completed with warnings").

The adapter never vendors qpdf. It runs the installation named by ARGUS_QPDF_PATH or `qpdf` on PATH. License: qpdf >= 11 is Apache-2.0
(the Debian package also ships MIT-style files for bundled SHA-2 code); see docs/LICENSE_MATRIX.md for what was verified.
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

MAX_OBSERVATIONS = 2000
MAX_VALUE_CHARS = 8192
_VERSION = re.compile(r"^qpdf version (\d+\.\d+\.\d+)\b")
_REF = re.compile(r"^\d+ \d+ R$")


def _locate() -> str:
    configured = os.environ.get("ARGUS_QPDF_PATH") or shutil.which("qpdf")
    if not configured:
        raise ToolUnavailableError("qpdf is not installed (set ARGUS_QPDF_PATH or put qpdf on PATH)")
    path = os.path.realpath(configured)
    if not os.path.isfile(path) or not os.access(path, os.X_OK):
        raise ToolUnavailableError(f"qpdf path is not an executable file: {configured}")
    return path


def parse_version(stdout: bytes) -> str:
    """`qpdf --version` prints 'qpdf version X.Y.Z' then a pointer line; only the first line is the version."""
    first = stdout.decode("utf-8", "replace").splitlines()[0] if stdout.strip() else ""
    m = _VERSION.match(first.strip())
    return m.group(1) if m else ""


class QpdfAdapter(ToolAdapter):
    name = "qpdf"
    adapter_version = "1"
    supported_kinds = frozenset({"pdf"})
    limits = Limits(timeout_s=60, cpu_s=60, memory_bytes=2 * 1024**3, max_output_bytes=32 * 1024**2)
    profile = "qpdf-structure"
    license_note = "Apache-2.0 (qpdf >= 11) as far as known; see docs/LICENSE_MATRIX.md for the verified part"

    def probe(self) -> ToolInfo:
        path = _locate()
        with tempfile.TemporaryDirectory(prefix="argus-probe-") as d:
            r = run_isolated([path, "--version"], cwd=d, limits=Limits(timeout_s=20, cpu_s=20))
        version = parse_version(r.stdout)
        if r.exit_code != 0 or not version:
            raise ToolUnavailableError(f"qpdf did not report a version (exit={r.exit_code}, stderr={r.stderr[:200]!r})")
        return ToolInfo(path, version, (path,))

    ARGS = ("--json", "--json-key=qpdf")

    def build_argv(self, info: ToolInfo, input_path: str) -> list[str]:
        return [*info.argv_prefix, *self.ARGS, input_path]

    def container_argv(self, input_path: str) -> list:
        return ["/opt/qpdf/qpdf", *self.ARGS, input_path]

    def container_version_argv(self) -> list:
        return ["/opt/qpdf/qpdf", "--version"]

    @staticmethod
    def parse_version(stdout: bytes) -> str:
        return parse_version(stdout)

    def parse(self, result: RunResult) -> ParsedOutput:
        warn = result.stderr.decode("utf-8", "replace").strip()
        if result.exit_code not in (0, 3):                       # 0 ok, 3 = warnings only; 2 = error (damaged, encrypted without password...)
            lines = warn.splitlines()
            errs = [x for x in lines if x.startswith("qpdf:")]                  # qpdf's own error line first; recovery warnings follow
            rest = [x for x in lines if not x.startswith("qpdf:")]
            return ParsedOutput([], True, f"qpdf exit code {result.exit_code}: {chr(10).join(errs + rest)[:300]}")
        try:
            doc = json.loads(result.stdout.decode("utf-8"))
            head, objs = doc["qpdf"][0], doc["qpdf"][1]
            if not isinstance(head, dict) or not isinstance(objs, dict):
                raise TypeError("unexpected qpdf JSON layout")
        except (ValueError, IndexError, TypeError, KeyError) as e:
            return ParsedOutput([], True, f"could not parse qpdf JSON output: {type(e).__name__}: {e}")
        out: list[ObservationData] = []
        truncated = False

        def add(key: str, value) -> None:
            nonlocal truncated
            if len(out) >= MAX_OBSERVATIONS:
                truncated = True
                return
            text = json.dumps(value, ensure_ascii=False, sort_keys=True)
            if len(text) > MAX_VALUE_CHARS:
                text = json.dumps(text[:MAX_VALUE_CHARS] + f"...[truncated, {len(text)} chars]", ensure_ascii=False)
                truncated = True
            out.append(ObservationData("metadata", key, text))

        for k in ("pdfversion", "maxobjectid"):
            if k in head:
                add(f"qpdf:{k}", head[k])
        trailer = (objs.get("trailer") or {}).get("value") if isinstance(objs.get("trailer"), dict) else None
        if isinstance(trailer, dict):
            for k in sorted(trailer):
                add(f"Trailer:{k.lstrip('/')}", trailer[k])
            ref = trailer.get("/Info")
            if isinstance(ref, str) and _REF.match(ref):
                info = objs.get(f"obj:{ref}")
                value = info.get("value") if isinstance(info, dict) else None
                if isinstance(value, dict):
                    for k in sorted(value):
                        add(f"Info:{k.lstrip('/')}", value[k])
        if warn:
            out.append(ObservationData("tool_message", "qpdf:warnings", json.dumps(warn[:MAX_VALUE_CHARS], ensure_ascii=False)))
        return ParsedOutput(out, False, "", truncated)
