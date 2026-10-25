"""Declarations of the integrated adapters (contract v1). Only what an adapter object cannot tell about itself is declared here; the version,
accepted kinds, limits, profile and input form are READ from the adapter by `contract.describe`, never copied.

A declaration is a claim about structure (which observation keys, which normalizers, which capability ids). It is checked against the recorded
fixtures by `contract.check_golden_against_declaration` and it carries no support claim: capability STATUS comes only from the generated
registry (docs/spec/CAPABILITY_REGISTRY.md).
"""
from __future__ import annotations

from .contract import AnalyzerDecl, ObservationDecl as O

DECLARATIONS = {
    "exiftool": AnalyzerDecl(
        capabilities=("metadata.exiftool.extract",),
        observations=(O("metadata", r"[^:\s]+:.+", "one observation per `-G1` tag (Group:Tag)"),
                      O("tool_message", r"[^:\s]+:(Error|Warning)", "ExifTool's own error/warning tags")),
        normalizers=("exiftool-metadata",),
        artifact_types=("content_timestamp", "device")),
    "qpdf": AnalyzerDecl(
        capabilities=("structure.qpdf.json",),
        observations=(O("metadata", r"(Info|Trailer|qpdf):.+"),
                      O("tool_message", r"qpdf:warnings")),
        normalizers=("qpdf-structure",),
        artifact_types=("content_timestamp",)),
    "sleuthkit_mmls": AnalyzerDecl(
        capabilities=("disk.sleuthkit_mmls.mbr_table",),
        observations=(O("metadata", r"mmls:(header|summary|quality|row:\d+)", "`mmls:quality` is added by parse_with_input"),
                      O("tool_message", r"mmls:warnings")),
        normalizers=("sleuthkit-mmls",),
        artifact_types=("disk_partition",)),
    "sleuthkit": AnalyzerDecl(
        capabilities=("disk.sleuthkit.fls_listing",),
        observations=(O("metadata", r"fls:(entry:\d+|summary|quality|states|crosscheck)", "quality/states/crosscheck are added by parse_with_input"),
                      O("tool_message", r"fls:warnings")),
        normalizers=("sleuthkit-fls",),
        artifact_types=("filesystem_entry", "filesystem_timestamp")),
    "sleuthkit_fls_partition": AnalyzerDecl(
        capabilities=("disk.sleuthkit_fls_partition.listing",),
        observations=(O("metadata", r"fls:(entry:\d+|summary|quality|states|crosscheck)|fs:partition", "`fs:partition` is appended by the worker"),
                      O("tool_message", r"fls:warnings")),
        normalizers=("sleuthkit-fls-partition",),
        artifact_types=("filesystem_entry", "filesystem_timestamp")),
}


def declaration(name: str):
    return DECLARATIONS.get(name)
