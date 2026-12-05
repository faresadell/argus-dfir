"""Deleted-file CONTENT triage for a bare ext/FAT filesystem image, using the real Sleuth Kit `fls` and `icat` as bounded subprocesses (run_bounded: no shell, scrubbed env, rlimits,
timeout, private network namespace where available) over a private 0700 copy of the verified bytes. For each deleted regular file the inode content is read in memory (<= 8 MiB), then only
its SHA-256, size, detected type and all-zero flag are kept. The recovered bytes are NOT stored as an evidence artifact (no derived-artifact custody here) and nothing is executed.
Names whose inode was reallocated are skipped: icat would return another file's data. Disk images with a partition table are not handled by this tool."""
from __future__ import annotations

import hashlib
import os
import re
import shutil
from typing import Any, Mapping, Optional

from .builtin import _ID, _SHA, _actor, _guard, _in_case, _obj
from .classify import classify_head
from .contracts import ToolFailed
from .forensics import _ANY
from .sandboxed import private_run, run_bounded, tool_read_roots
from .tools import AVAILABLE, UNAVAILABLE, ToolRegistry, ToolSpec

MAX_IMAGE = 64 * 1024 * 1024
MAX_FILES = 25
MAX_FILE_BYTES = 8 * 1024 * 1024
_LINE = re.compile(rb"^([a-zA-Z\-])/([a-zA-Z\-]) \* (\d{1,20})(\(realloc\))?:\t(.*)$", re.S)
REC_IN = _obj({"evidence_id": _ID, "offset_sectors": {"type": "integer", "minimum": 0, "maximum": 4294967295}}, ["evidence_id"])
OUT = _obj({"evidence_id": _ID, "evidence_sha256": _SHA, "input_truncated": {"type": "boolean"}, "tsk_version": {"type": "string"}, "files": {"type": "array"},
            "skipped": {"type": "array"}, "deleted_total": {"type": "integer"}, "isolation": _ANY, "offset_sectors": {"type": "integer"}}, ["evidence_id", "evidence_sha256", "input_truncated", "tsk_version", "files", "skipped", "deleted_total", "isolation"])
EXT_TYPES = {".exe": "executable", ".dll": "executable", ".scr": "executable", ".elf": "executable", ".jpg": "image", ".jpeg": "image", ".png": "image", ".pdf": "pdf",
             ".docx": "office_document", ".xlsx": "office_document", ".pptx": "office_document", ".pcap": "pcap", ".db": "sqlite_db", ".sqlite": "sqlite_db"}


def _bin(name: str) -> Optional[str]:
    p = os.environ.get(f"ARGUS_{name.upper()}_PATH") or shutil.which(name)
    return os.path.realpath(p) if p and os.access(p, os.X_OK) else None


def tsk_version() -> Optional[str]:
    f = _bin("fls")
    if not f:
        return None
    try:
        r = run_bounded([f, "-V"], timeout_s=10, want_net_isolation=False)
    except OSError:
        return None
    m = re.search(rb"ver (\d+\.\d+\.\d+)", r["stdout"] + r["stderr"])
    return m.group(1).decode() if m else None


def parse_fls_deleted(stdout: bytes) -> tuple:
    """-> (files [{inode, path, realloc}], other_count). Only regular files ('r/r') are candidates."""
    files, other = [], 0
    for raw in stdout.split(b"\n"):
        if not raw.strip():
            continue
        m = _LINE.match(raw)
        if not m:
            other += 1
            continue
        if m.group(1) != b"r":
            other += 1
            continue
        files.append({"inode": int(m.group(3)), "realloc": bool(m.group(4)), "path": m.group(5).decode("utf-8", "replace")[:300]})
    return files, other


MAX_PRESERVE = 10


def register_recovery_tools(tools: ToolRegistry, svc: Any) -> None:
    def recover(call, p: Mapping[str, Any], preserve: bool) -> Mapping[str, Any]:
        fls, icat, ver = _bin("fls"), _bin("icat"), tsk_version()
        if not (fls and icat and ver):
            raise ToolFailed("fls/icat (The Sleuth Kit) are not available", code="tool_unavailable")
        parent = _in_case(svc, call, p["evidence_id"])
        off = int(p.get("offset_sectors") or 0)
        oa = ["-o", str(off)] if off else []                                   # filesystem start (512-byte sectors) inside a partitioned disk image
        r = svc._read_for_parse_as(_actor(call), p["evidence_id"], "disk.recover_deleted", MAX_IMAGE)
        if r["truncated"]:
            raise ToolFailed("image larger than the 64 MiB analysis limit: not analysed", code="input_too_large")
        roots = sorted({*tool_read_roots(fls), *tool_read_roots(icat)})
        with private_run(r["data"], "argus-recover-", "image.bin") as pr:    # 0400 copy, own HOME/TMPDIR; Landlock-confined where available
            img, conf = pr.input, pr.confinement(roots)
            ls = run_bounded([fls, "-r", "-d", "-p", *oa, img], timeout_s=60, env_extra=pr.env, confine=conf)
            if ls["timed_out"] or ls["exit_code"] != 0:
                raise ToolFailed("fls could not read the filesystem at this offset: "
                                 + ls["stderr"].decode("utf-8", "replace")[:120], code="unsupported_input")
            cands, other = parse_fls_deleted(ls["stdout"])
            files: list = []
            skipped: list = []
            iso = ls["isolation"]
            for c in cands:
                if c["realloc"]:
                    skipped.append({"inode": c["inode"], "path": c["path"], "reason": "inode reallocated: icat would return another file's content"})
                    continue
                if len(files) >= MAX_FILES:
                    skipped.append({"inode": c["inode"], "path": c["path"], "reason": f"more than {MAX_FILES} deleted files: not read"})
                    continue
                ic = run_bounded([icat, "-r", *oa, img, str(c["inode"])], timeout_s=30, max_out=MAX_FILE_BYTES, env_extra=pr.env, confine=conf)
                if ic["timed_out"] or ic["exit_code"] != 0:
                    skipped.append({"inode": c["inode"], "path": c["path"], "reason": "icat failed: " + ic["stderr"].decode("utf-8", "replace")[:80]})
                    continue
                b = ic["stdout"]
                head = b[:2048]
                rec_f = {"inode": c["inode"], "path": c["path"], "bytes": len(b), "truncated": ic["truncated"], "sha256": hashlib.sha256(b).hexdigest(),
                         "all_zero": len(b) > 0 and not any(b), "evidence_type": classify_head(head, len(b))["evidence_type"] if b else "empty"}
                if preserve:
                    rec_f.update(_preserve(svc, call, parent, b, rec_f, off, ver, sum(1 for f in files if f.get("derived_evidence_id"))))
                files.append(rec_f)
            iso["input_copy_unchanged"] = pr.input_unchanged()
            iso["private_dirs"] = "per-run 0700 directory with its own HOME and TMPDIR; input is a 0400 copy (the evidence itself is never exposed)"
        if not iso["input_copy_unchanged"]:
            raise ToolFailed("The Sleuth Kit modified its input copy: result discarded (the evidence itself was never exposed)", code="tool_error")
        return {"evidence_id": r["evidence_id"], "evidence_sha256": r["evidence_sha256"], "input_truncated": False, "tsk_version": ver, "files": files, "skipped": skipped,
                "deleted_total": len(cands), "isolation": iso, "offset_sectors": off}

    def rec_tool(call, p):
        return recover(call, p, False)

    def preserve_tool(call, p):
        return recover(call, p, True)

    def state() -> tuple:
        v = tsk_version()
        if v is None or not _bin("icat"):
            return UNAVAILABLE, "fls/icat (The Sleuth Kit) not found or not runnable"
        return AVAILABLE, f"The Sleuth Kit {v}"

    tools.register(ToolSpec("disk.recover_deleted", "Deleted-file content triage (fls + icat)", "1.0.0",
                            "Real fls/icat over a private copy of a bare filesystem image: for up to 25 deleted regular files returns sha256, size, detected type and zero-fill only. "
                            "Content is not stored or executed; reallocated inodes are skipped.", REC_IN, OUT, frozenset({"filesystem.ext.inspect"}), _guard(rec_tool),
                            permissions=frozenset({"evidence.open_for_analysis"}), evidence_params=("evidence_id",), timeout_s=300, availability=state,
                            restrictions={"reads_content": True, "network": "none", "shell": False, "max_bytes": MAX_IMAGE, "execution": "bounded subprocess"}))
    tools.register(ToolSpec("disk.preserve_deleted", "Deleted-file content recovery with preservation (fls + icat)", "1.0.0",
                            "As disk.recover_deleted, and additionally preserves each recovered file (<= 8 MiB, up to 10, not empty or all zero) as a NEW derived evidence item of the same case "
                            "through the normal ingest path (hash, immutable object, custody, audit, provenance to the parent). Needs evidence.ingest, which the requester must hold.",
                            REC_IN, OUT, frozenset({"filesystem.ext.inspect"}), _guard(preserve_tool), permissions=frozenset({"evidence.open_for_analysis", "evidence.ingest"}),
                            evidence_params=("evidence_id",), timeout_s=300, availability=state,
                            restrictions={"reads_content": True, "network": "none", "shell": False, "max_bytes": MAX_IMAGE, "execution": "bounded subprocess", "writes_derived_evidence": True}))


def _preserve(svc: Any, call: Any, parent: Any, data: bytes, f: dict, off: int, ver: str, already: int) -> dict:
    """Preserve ONE recovered file as derived evidence (see EvidenceService._ingest_derived_as). Never raises: a refusal is reported on the file."""
    from ..errors import AuthorizationError, ValidationError
    why = None
    if f["truncated"]:
        why = "content larger than the per-file limit: not preserved"
    elif not data or f["all_zero"]:
        why = "no recoverable content (empty or all zero bytes): not preserved"
    elif already >= MAX_PRESERVE:
        why = f"more than {MAX_PRESERVE} files: not preserved"
    if why:
        return {"preserved": False, "preserve_note": why}
    name = os.path.basename(f["path"].replace("\\", "/")) or f"inode-{f['inode']}"
    try:
        rec, reused = svc._ingest_derived_as(f"engine:{call.requested_by}"[:120], parent.case_id, data, filename="recovered-" + name, parent=parent,
                                             provenance={"method": f"The Sleuth Kit {ver} fls/icat (deleted file content)", "inode": f["inode"], "path": f["path"],
                                                         "partition_offset_sectors": off, "derivation_key": f"icat:{off}:{f['inode']}", "recovered_by": "argus-engine"})
    except (AuthorizationError, ValidationError) as e:
        return {"preserved": False, "preserve_note": f"not preserved: {type(e).__name__}"}
    return {"preserved": True, "derived_evidence_id": rec.id, "derived_reused": reused, "derived_sha256": rec.sha256}


def add_recovery_findings(r, out: Mapping[str, Any], ev: str) -> None:
    """Observations/findings from a `disk.recover_deleted` output, appended to an agent's Result."""
    from .results import EvidenceRef
    ref = EvidenceRef(ev, out["evidence_sha256"])
    fs = out["files"]
    r.observation(f"{out['deleted_total']} deleted regular file name(s); content read for {len(fs)} (TSK {out['tsk_version']}), {len(out['skipped'])} skipped", basis=[ref],
                  data={"isolation": out["isolation"], "skipped": out["skipped"][:20]})
    for f in fs:
        ext = os.path.splitext(f["path"].lower())[1]
        b = [EvidenceRef(ev, out["evidence_sha256"], f"inode {f['inode']}")]
        pres = f" -> preserved as evidence {f['derived_evidence_id']}" + (" (already existed)" if f.get("derived_reused") else "") if f.get("preserved") else ""
        r.observation(f"deleted {f['path']}: {f['bytes']} byte(s), type {f['evidence_type']}, sha256 {f['sha256']}" + (", all zero bytes" if f["all_zero"] else "") + pres, basis=b,
                      data={"artifact": "deleted_file_content", **{k: f[k] for k in ("inode", "path", "bytes", "sha256", "evidence_type", "all_zero", "truncated")},
                            **({"derived_evidence_id": f["derived_evidence_id"], "derived_reused": f["derived_reused"]} if f.get("preserved") else {}),
                            **({"preserve_note": f["preserve_note"]} if f.get("preserve_note") else {})})
        if f["evidence_type"] == "executable":
            r.finding(f"Deleted file {f['path']} still holds executable content", basis=b, severity="medium", confidence=0.8,
                      detail=f"The inode content (sha256 {f['sha256']}) has an ELF/PE header. It was hashed and typed only; it was not executed or stored. The data may be partly overwritten.",
                      data={"rule": "deleted_executable_content", "inode": f["inode"], "path": f["path"], "sha256": f["sha256"]})
        elif ext in EXT_TYPES and f["evidence_type"] not in (EXT_TYPES[ext], "empty") and not f["all_zero"]:
            r.finding(f"Deleted file {f['path']}: content type '{f['evidence_type']}' does not match its extension '{ext}'", basis=b, severity="low", confidence=0.6,
                      detail="Type detection uses the first bytes only; mismatches can come from renaming, overwritten blocks or an unsupported format.",
                      data={"rule": "deleted_type_mismatch", "inode": f["inode"], "path": f["path"], "detected": f["evidence_type"], "extension": ext})
    kept = sum(1 for f in fs if f.get("preserved"))
    r.warnings.append(("deleted-file content: " + (f"{kept} file(s) preserved as derived evidence items; the rest are hashed and typed only" if kept else "hashed and typed only, NOT preserved as an evidence item"))
                      + "; recovered data may be partly or wholly overwritten (all-zero or mismatching data is reported as found)")
