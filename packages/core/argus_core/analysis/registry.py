"""Which tools are integrated and which are only planned. Status is derived from code, never from prose:
a tool is `integrated` only if an adapter is registered here."""
from __future__ import annotations

from typing import Optional

from ..errors import ToolUnavailableError, ValidationError
from .adapter import ToolAdapter
from .exiftool import ExifToolAdapter
from .qpdf import QpdfAdapter
from .mmls import SleuthKitMmlsAdapter
from .sleuthkit import SleuthKitFlsAdapter, SleuthKitPartitionFlsAdapter

# Planned, NOT integrated: no execution, parsing or tests exist for them. Platform/licence notes are unverified.
PLANNED = {
    "volatility3": "memory dumps; needs symbol tables per OS build; licence (Volatility Software License) to be reviewed",
    "yara": "pattern matching; BSD-3 as far as known; rules governance needed",
    "tshark": "pcap dissection; GPL; dissectors have a history of vulnerabilities, needs strong isolation",
    "autopsy": "GUI platform on top of Sleuth Kit; Java; not a library, integration route to be decided",
    "plaso": "timeline generation (log2timeline); Apache-2.0 as far as known",
    "kape": "Windows triage collector; proprietary, Windows-only, licence terms to be reviewed",
    "ftk-imager": "Windows imaging tool; proprietary freeware, Windows-only (CLI limited), cannot be bundled",
}


class AdapterRegistry:
    def __init__(self, adapters: list[ToolAdapter]) -> None:
        self._by_name = {a.name: a for a in adapters}

    def get(self, name: str) -> ToolAdapter:
        if name in self._by_name:
            return self._by_name[name]
        if name in PLANNED:
            raise ValidationError(f"tool {name!r} is planned but NOT integrated")
        raise ValidationError(f"unknown tool {name!r}")

    def names(self) -> list[str]:
        return sorted(self._by_name)

    def catalog(self) -> list[dict]:
        """Static facts about integrated and planned tools. Nothing is executed or probed: availability on a worker
        is reported by workers (see EvidenceService.tool_status), never discovered by the API process."""
        rows = [{"tool": n, "integrated": True, "kinds": sorted(a.supported_kinds), "license_note": a.license_note,
                 "profile": a.profile} for n, a in sorted(self._by_name.items())]
        rows += [{"tool": n, "integrated": False, "available": False, "state": "planned", "note": note}
                 for n, note in sorted(PLANNED.items())]
        return rows

    def status(self) -> list[dict]:
        """Probes the tools by EXECUTING them in this process (CLI / development only; the API must not call this)."""
        rows = []
        for n, a in sorted(self._by_name.items()):
            try:
                info = a.probe()
                rows.append({"tool": n, "integrated": True, "available": True, "version": info.version,
                             "kinds": sorted(a.supported_kinds), "license_note": a.license_note})
            except ToolUnavailableError as e:
                rows.append({"tool": n, "integrated": True, "available": False, "reason": str(e),
                             "kinds": sorted(a.supported_kinds), "license_note": a.license_note})
        rows += [{"tool": n, "integrated": False, "available": False, "note": note} for n, note in sorted(PLANNED.items())]
        return rows


def default_registry() -> AdapterRegistry:
    return AdapterRegistry([ExifToolAdapter(), QpdfAdapter(), SleuthKitFlsAdapter(), SleuthKitMmlsAdapter(), SleuthKitPartitionFlsAdapter()])
