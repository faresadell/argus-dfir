"""The tool adapter contract. A tool is "integrated" only when an adapter exists that implements ALL of:
probing the real binary and its version, building a safe argv from an evidence COPY, running it through
`runner.run_isolated`, parsing its real output into observations, reporting errors honestly, and has tests.
"""
from __future__ import annotations

import abc
from dataclasses import dataclass, field

from .filetype import FileType
from .runner import Limits, RunResult


@dataclass(frozen=True)
class ToolInfo:
    path: str
    version: str
    argv_prefix: tuple  # absolute argv that starts the tool (e.g. perl + script)


@dataclass(frozen=True)
class ObservationData:
    kind: str
    key: str
    value_json: str  # JSON text, exactly what the tool reported


@dataclass(frozen=True)
class ParsedOutput:
    observations: list
    failed: bool = False
    error: str = ""
    truncated: bool = False


class ToolAdapter(abc.ABC):
    name: str
    adapter_version: str
    supported_kinds: frozenset
    limits: Limits = Limits()
    license_note: str = "not assessed"
    profile: str = ""   # server-side execution profile name; clients never choose it
    partition_input: bool = False   # Phase 12: the job also names ONE disk_partition artifact; the worker runs the tool on a bounded view of it

    def accepts(self, ft: FileType) -> bool:
        return ft.kind in self.supported_kinds

    @staticmethod
    def parse_version(stdout: bytes) -> str:
        """Version text from the tool's version command output ('' when it is not a plausible version). Default: the whole output."""
        v = stdout.decode("utf-8", "replace").strip()
        return v if v and len(v) <= 32 and v.replace(".", "").isdigit() else ""

    @abc.abstractmethod
    def probe(self) -> ToolInfo:
        """Locate the real tool and read its version. Raise ToolUnavailableError if it is not there."""

    @abc.abstractmethod
    def build_argv(self, info: ToolInfo, input_path: str) -> list[str]:
        """Absolute-path argv; `input_path` is a private copy with a fixed, safe name."""

    def crosscheck_container_argv(self, input_path: str):
        """Phase 13: argv (inside the sandbox) of an OPTIONAL second execution on the same input whose output is compared with the first by
        `parse_with_input(..., crosscheck=<RunResult>)`. None (default) = the tool has no second execution."""
        return None

    def crosscheck_build_argv(self, info: ToolInfo, input_path: str):
        return None

    def parse_with_input(self, result: RunResult, input_path: str, crosscheck=None) -> ParsedOutput:
        """Like `parse`, for adapters that also need to read the (private, read-only-by-convention) working copy of the evidence, e.g. to
        record facts about the input that the tool does not report. Default: ignore the input. `input_path` is never passed to a shell."""
        return self.parse(result)

    @abc.abstractmethod
    def parse(self, result: RunResult) -> ParsedOutput:
        """Turn real output into observations. Never invent values; report parse failures as failed=True."""
