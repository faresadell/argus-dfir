"""Evidence-store consistency check and (explicit) repair. Phase 18; design and invariants: docs/spec/PHASE18_REVIEW.md.

    python -m argus_core.storecheck [--verify-hashes] [--case ID] [--upload-dir DIR]                     read-only report (default)
    python -m argus_core.storecheck --repair [--retry-anchors] [--quarantine-days N]                       conservative, audited repair

Checks the database, the object store and the anchor log as ONE logical set and reports every inconsistency under its own code:
  database -> store   missing_bytes, size_mismatch, hash_mismatch (--verify-hashes), unreadable, bad_storage_path, disposed_bytes_remain (warning)
  store -> database   orphan_object (dead owner: repairable), ingest_in_progress (live owner: left alone), orphan_unowned / orphan_ambiguous_owner
                      (reported, never touched), malformed_object
  staging / spool     stale_staging_part, stale_intent, stale_upload_spool (dead owner: repairable); *_in_progress; *_unowned / *_ambiguous (untouched)
  quarantine          quarantine_expired (repairable), quarantine_invalid, quarantined_object_referenced
  anchors             anchor_log_missing, anchor_log_corrupt, chain_broken, anchor_conflict, anchored_entry_missing, anchor_duplicate_conflict,
                      anchored_chain_not_in_database (errors); anchor_interior_gap, anchor_tail_lag, anchors_pending_journal (warnings)
`consistent` is true only when no finding above severity `info` exists. Exit status: 0 consistent, 1 findings, 2 cannot determine (database
unreadable, bad usage): nothing is repaired then (fail closed).

REPAIR NEVER: deletes or moves an object the database references (re-checked per target immediately before acting), reconstructs bytes, touches a
live owner, or acts on anything whose ownership or reference status is uncertain. Orphan objects are quarantined (kept `--quarantine-days`, default
14, ARGUS_STORE_QUARANTINE_DAYS 1..365), never deleted earlier. Anchors are never created from database reads: `--retry-anchors` replays only the
tuples a failed anchor write journaled at commit time, after verifying them against the database chain."""
from __future__ import annotations

import argparse
import fcntl
import json
import logging
import os
import sys
import time
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from .anchors import analyze
from .errors import ArgusError, ConfigError, NotFoundError, ValidationError
from .hashchain import verify_chain
from .sandbox import owner
from .streamhash import hash_file
from . import store as store_mod

log = logging.getLogger("argus.storecheck")

ERROR, WARNING, INFO = "error", "warning", "info"
LOCK = "storecheck.lock"
EXIT_OK, EXIT_FINDINGS, EXIT_UNAVAILABLE = 0, 1, 2


class Unavailable(Exception):
    """The database could not be read: nothing may be concluded or repaired."""


@dataclass
class Finding:
    code: str
    severity: str
    resource: str
    name: str
    detail: str
    case_id: Optional[str] = None
    repairable: bool = False
    action: Optional[str] = None          # filled by repair: what happened, or why nothing did
    extra: dict = field(default_factory=dict)


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _is_uuid(name: str) -> bool:
    try:
        return str(uuid.UUID(name)) == name
    except ValueError:
        return False


class StoreChecker:
    def __init__(self, svc, *, upload_dir: Optional[Path] = None, quarantine_days: int = 14) -> None:
        self.svc, self.repo, self.store, self.anchors = svc, svc.repo, svc.store, svc.anchors
        self.upload_dir = Path(upload_dir) if upload_dir else None
        self.quarantine_days = quarantine_days
        self.host = os.uname().nodename
        self.actor = f"store-reconciler:{self.host}"

    # ---- ownership helpers --------------------------------------------------------------------------------------------------------------------
    @staticmethod
    def _verdict(path: Path) -> tuple[Optional[dict], str]:
        rec = owner.read_file(path)
        return rec, ("ambiguous" if rec is None else owner.classify(rec))

    def _reference(self, evidence_id: str):
        """True / False / None (cannot be determined). Asked again immediately before every destructive step."""
        try:
            self.repo.get_evidence(evidence_id)
            return True
        except NotFoundError:
            return False
        except Exception:  # noqa: BLE001
            return None

    # ---- the read-only check ---------------------------------------------------------------------------------------------------------------------
    def check(self, *, verify_hashes: bool = False, case_id: Optional[str] = None) -> dict:
        try:
            rows = self.repo.all_evidence()
        except Exception as e:  # noqa: BLE001
            raise Unavailable(f"database unreadable: {type(e).__name__}") from e
        by_id = {r.id: r for r in rows}
        scope = [r for r in rows if case_id is None or r.case_id == case_id]
        f: list[Finding] = []
        self._db_to_store(scope, f, verify_hashes)
        intents, token_files = self._incoming(f, by_id)
        self._objects(by_id, intents, f)
        self._staging(token_files, by_id, f)
        self._spool(f)
        self._quarantine(by_id, f)
        self._anchor_chains(rows, scope, f)
        pend = self.anchors.journal_read()
        if pend:
            f.append(Finding("anchors_pending_journal", WARNING, "anchors", self.anchors.journal_path.name,
                             f"{len(pend)} anchor write(s) failed after their commit and are journaled; replay with --repair --retry-anchors", repairable=True,
                             extra={"entries": len(pend)}))
        counts: dict = {}
        for x in f:
            counts[x.severity] = counts.get(x.severity, 0) + 1
        # `consistent` says the three stores agree on STRUCTURE (rows, objects, sizes, chains, anchors). Only a run with --verify-hashes also proves that
        # every stored byte still has its recorded hash; `level` states which of the two this report is.
        return {"at": _now_iso(), "host": self.host, "consistent": all(x.severity == INFO for x in f), "counts": counts,
                "level": "structure+hashes" if verify_hashes else "structure",
                "checked": {"evidence_rows": len(scope), "evidence_rows_total": len(rows), "case": case_id, "hashes_verified": verify_hashes},
                "findings": [asdict(x) for x in f]}

    # database -> store
    def _db_to_store(self, rows, f, verify_hashes) -> None:
        disposed = self.repo.disposed_evidence_ids() if hasattr(self.repo, "disposed_evidence_ids") else set()
        for r in rows:
            if r.id in disposed:                             # disposed under the retention policy (migration 0014): absence is expected
                try:
                    present = os.path.lexists(self.store.path_for(r.storage_relpath))
                except ValidationError:
                    present = False
                if present:
                    f.append(Finding("disposed_bytes_remain", WARNING, "evidence", r.id, "disposal is recorded but bytes remain in the object store; "
                                     "execute the disposal request again to remove them", r.case_id))
                continue
            try:
                path = self.store.path_for(r.storage_relpath)
            except ValidationError:
                f.append(Finding("bad_storage_path", ERROR, "evidence", r.id, "recorded storage path escapes the store root", r.case_id))
                continue
            try:
                st = os.lstat(path)
            except FileNotFoundError:
                f.append(Finding("missing_bytes", ERROR, "evidence", r.id, "the database references bytes that are not in the object store "
                                 "(never reconstructed automatically)", r.case_id))
                continue
            except OSError as e:
                f.append(Finding("unreadable", ERROR, "evidence", r.id, f"{type(e).__name__}: {e.strerror}", r.case_id))
                continue
            if not os.path.isfile(path) or os.path.islink(path):
                f.append(Finding("missing_bytes", ERROR, "evidence", r.id, "the stored object is not a regular file", r.case_id))
            elif st.st_size != r.size_bytes:
                f.append(Finding("size_mismatch", ERROR, "evidence", r.id, f"size {st.st_size} on disk vs {r.size_bytes} recorded", r.case_id))
            elif verify_hashes:
                try:
                    d = hash_file(str(path), self.svc.chunk_size)
                except OSError as e:
                    f.append(Finding("unreadable", ERROR, "evidence", r.id, f"{type(e).__name__}: {e.strerror}", r.case_id))
                    continue
                if d.sha256 != r.sha256:
                    f.append(Finding("hash_mismatch", ERROR, "evidence", r.id, "SHA-256 of the stored bytes differs from the recorded hash "
                                     "(read-only check: no state change was recorded)", r.case_id))

    # incoming/: group files by token and read the ownership records
    def _incoming(self, f, by_id):
        inc = self.store.incoming
        token_files: dict = {}
        intents: dict = {}                     # evidence_id -> list of (path, record, verdict)
        for e in sorted(inc.iterdir()) if inc.is_dir() else []:
            tok, _, ext = e.name.partition(".")
            if e.is_symlink() or not e.is_file() or ext not in ("part", "intent") or len(tok) != 32:
                f.append(Finding("unrecognized_entry", WARNING, "staging", e.name, "unexpected entry in incoming/ (left untouched)"))
                continue
            token_files.setdefault(tok, {})[ext] = e
        for tok, files in token_files.items():
            if "intent" in files:
                rec, verdict = self._verdict(files["intent"])
                files["rec"], files["verdict"] = rec, verdict
                eid = rec.get("evidence_id") if rec else None
                if isinstance(eid, str):
                    intents.setdefault(eid, []).append((files["intent"], rec, verdict))
        return intents, token_files

    # object store -> database
    def _objects(self, by_id, intents, f) -> None:
        root = self.store.objects
        for e in sorted(root.iterdir()) if root.is_dir() else []:
            if e.is_symlink() or not e.is_dir() or not _is_uuid(e.name):
                f.append(Finding("malformed_object", WARNING, "object", e.name, "not an evidence object directory (symlink, file or non-UUID name); left untouched"))
                continue
            if e.name in by_id:
                extra = sorted(c.name for c in e.iterdir() if c.name != "original")
                if extra:
                    f.append(Finding("malformed_object", WARNING, "object", e.name, f"referenced object directory holds unexpected entries {extra[:5]}; left untouched",
                                     by_id[e.name].case_id))
                continue                                     # referenced: never an orphan, never touched
            owners = intents.get(e.name, [])
            if not owners:
                f.append(Finding("orphan_unowned", WARNING, "object", e.name, "no database row and no ownership record (e.g. a crash before Phase 18): ownership "
                                 "cannot be established, left untouched"))
            elif any(v == "alive" for _, _, v in owners):
                f.append(Finding("ingest_in_progress", INFO, "object", e.name, "no row yet, but a live ingest owns it"))
            elif any(v == "ambiguous" for _, _, v in owners):
                f.append(Finding("orphan_ambiguous_owner", WARNING, "object", e.name, "no database row; the ownership record is ambiguous (other host/PID "
                                 "namespace or malformed): left untouched"))
            else:
                f.append(Finding("orphan_object", WARNING, "object", e.name, "no database row and the ingest that created it is dead: a confirmed orphan",
                                 repairable=True, extra={"intents": [str(p.name) for p, _, _ in owners]}))

    # incoming/: parts and intents
    def _staging(self, token_files, by_id, f) -> None:
        for tok, files in token_files.items():
            part, intent, rec, verdict = files.get("part"), files.get("intent"), files.get("rec"), files.get("verdict")
            eid = rec.get("evidence_id") if rec else None
            if part is not None:
                if intent is None:
                    f.append(Finding("staging_unowned", WARNING, "staging", part.name, "staged bytes without an ownership record: left untouched"))
                elif verdict == "alive":
                    f.append(Finding("staging_in_progress", INFO, "staging", part.name, "a live ingest is writing it"))
                elif verdict == "ambiguous":
                    f.append(Finding("staging_ambiguous", WARNING, "staging", part.name, "ownership record ambiguous: left untouched"))
                else:
                    f.append(Finding("stale_staging_part", WARNING, "staging", part.name, "staged bytes of a dead ingest (never registered)", repairable=True))
                continue
            if intent is not None and rec is None:
                f.append(Finding("intent_malformed", WARNING, "staging", intent.name, "ownership record unreadable or malformed: left untouched"))
                continue
            if intent is not None and verdict == "dead":
                objdir = self.store.objects / eid if isinstance(eid, str) and _is_uuid(eid) else None
                if objdir is not None and objdir.is_dir() and eid not in by_id:
                    continue                         # reported with its orphan object; removed together with it
                f.append(Finding("stale_intent", INFO, "staging", intent.name, "ownership record of a finished or dead ingest with nothing left to describe",
                                 repairable=True))

    # API upload spool
    def _spool(self, f) -> None:
        d = self.upload_dir
        if d is None or not d.is_dir():
            return
        for e in sorted(d.iterdir()):
            if e.name.endswith(".owner"):
                if not (d / e.name[:-6]).exists():
                    rec, verdict = self._verdict(e)
                    if verdict == "dead":
                        f.append(Finding("stale_upload_spool", INFO, "upload_spool", e.name, "ownership record without its spool file (dead owner)", repairable=True))
                continue
            if e.is_symlink() or not e.is_file() or not e.name.startswith("up-"):
                f.append(Finding("unrecognized_entry", WARNING, "upload_spool", e.name, "unexpected entry in the upload spool (left untouched)"))
                continue
            rec, verdict = self._verdict(d / (e.name + ".owner"))
            if rec is None and not (d / (e.name + ".owner")).exists():
                f.append(Finding("upload_spool_unowned", WARNING, "upload_spool", e.name, "spool file without an ownership record: left untouched (age alone never "
                                 "authorizes deletion)"))
            elif verdict == "alive":
                f.append(Finding("upload_in_progress", INFO, "upload_spool", e.name, "a live API process owns it"))
            elif verdict == "ambiguous":
                f.append(Finding("upload_spool_ambiguous", WARNING, "upload_spool", e.name, "ownership record ambiguous: left untouched"))
            else:
                f.append(Finding("stale_upload_spool", WARNING, "upload_spool", e.name, "spool file of a dead API process", repairable=True))

    # quarantine of orphan objects
    def _quarantine(self, by_id, f) -> None:
        q = self.store.quarantine_dir
        if not q.is_dir() or q.is_symlink():
            return
        now, ret = time.time(), self.quarantine_days * 86400.0
        for e in sorted(q.iterdir()):
            try:
                man = json.loads((e / store_mod.MANIFEST).read_text())
                eid, moved = str(man["evidence_id"]), float(man["moved_at"])
                uuid.UUID(eid)
            except (OSError, ValueError, KeyError, TypeError):
                f.append(Finding("quarantine_invalid", WARNING, "quarantine", e.name, "no valid manifest: never purged, left untouched"))
                continue
            if eid in by_id:
                f.append(Finding("quarantined_object_referenced", ERROR, "quarantine", e.name, "the database references this quarantined object (e.g. after a "
                                 "restore): it is never purged; restoring it is an operator decision", by_id[eid].case_id))
            elif now - moved >= ret and man.get("reason") == "orphan_dead_owner":
                f.append(Finding("quarantine_expired", INFO, "quarantine", e.name, f"retention of {self.quarantine_days} days passed", repairable=True))
            else:
                f.append(Finding("quarantined_orphan", INFO, "quarantine", e.name, "retained orphan object (kept until its retention ends)"))

    # anchors
    def _anchor_chains(self, rows, scope, f) -> None:
        def one(chain, entries, case):
            rep = verify_chain(entries)
            if not rep.ok:
                f.append(Finding("chain_broken", ERROR, "chain", chain, f"hash chain does not verify at seq {rep.broken_at_seq}: {rep.reason}", case))
                return
            try:
                anchors = self.anchors.read(chain)
            except ValueError as e:
                f.append(Finding("anchor_log_corrupt", ERROR, "anchor", chain, str(e), case))
                return
            if entries and not anchors:
                f.append(Finding("anchor_log_missing", ERROR, "anchor", chain, "non-empty chain with no anchor lines (anchor log missing or wiped)", case))
                return
            a = analyze({e.seq: e.entry_hash for e in entries}, anchors)
            sample = lambda k: a[k][:10]  # noqa: E731
            if a["conflicts"]:
                f.append(Finding("anchor_conflict", ERROR, "anchor", chain, f"anchor and chain disagree about the hash of seq {sample('conflicts')}", case))
            if a["anchored_missing"]:
                f.append(Finding("anchored_entry_missing", ERROR, "anchor", chain, f"anchored seq {sample('anchored_missing')} is not in the chain (truncation, or a "
                                 "database older than the anchors)", case))
            if a["duplicate_conflicts"]:
                f.append(Finding("anchor_duplicate_conflict", ERROR, "anchor", chain, f"seq {sample('duplicate_conflicts')} anchored twice with different hashes", case))
            if a["interior_gaps"]:
                f.append(Finding("anchor_interior_gap", WARNING, "anchor", chain, f"{len(a['interior_gaps'])} entr(ies) older than the newest anchor have no "
                                 f"anchor line (seq {sample('interior_gaps')}); not fully anchored", case, extra={"count": len(a["interior_gaps"])}))
            if a["tail_lag"]:
                f.append(Finding("anchor_tail_lag", WARNING, "anchor", chain, f"{len(a['tail_lag'])} newest entr(ies) have no anchor yet (seq {sample('tail_lag')}); not "
                                 "fully anchored", case, extra={"count": len(a["tail_lag"])}))
            if a["out_of_order"]:
                f.append(Finding("anchor_out_of_order", INFO, "anchor", chain, f"{a['out_of_order']} anchor line(s) out of order (late replay)", case))

        try:
            one("audit", self.repo.audit_chain(), None)
            for r in scope:
                one(f"custody-{r.id}", self.repo.custody_chain(r.id), r.case_id)
        except Exception as e:  # noqa: BLE001
            raise Unavailable(f"database unreadable: {type(e).__name__}") from e
        known = {"audit"} | {f"custody-{r.id}" for r in rows}
        try:
            names = sorted(p.stem for p in self.anchors.dir.glob("*.anchor"))
        except OSError:
            names = []
        for n in names:
            if n in known:
                continue
            if n.startswith("custody-"):
                f.append(Finding("anchored_chain_not_in_database", ERROR, "anchor", n, "an anchor file exists for evidence the database does not have (database older "
                                 "than the anchors, or the evidence row was removed)"))
            else:
                f.append(Finding("unknown_anchor_file", WARNING, "anchor", n, "anchor file of an unknown chain (left untouched)"))

    # ---- repair (explicit) ----------------------------------------------------------------------------------------------------------------------------
    def _audit(self, action: str, object_id: str, details: dict) -> None:
        self.svc._anchor(self.repo.append_audit(self.svc.clock(), self.actor, action, "store", object_id, {**details, "host": self.host}))

    def repair(self, *, retry_anchors: bool = False, verify_hashes: bool = False, case_id: Optional[str] = None) -> dict:
        lockfd = os.open(self.store.root / LOCK, os.O_WRONLY | os.O_CREAT, 0o600)
        try:
            try:
                fcntl.flock(lockfd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                raise Unavailable("another storecheck --repair is running on this store") from None
            report = self.check(verify_hashes=verify_hashes, case_id=case_id)       # a FRESH view; raises Unavailable (no repair) when the DB cannot be read
            actions = []
            for fd in report["findings"]:
                if not fd["repairable"]:
                    continue
                code, name = fd["code"], fd["name"]
                try:
                    if code == "orphan_object":
                        res = self._repair_orphan(name)
                    elif code == "stale_staging_part":
                        res = self._repair_staging(name)
                    elif code == "stale_intent":
                        res = self._repair_intent(name)
                    elif code == "stale_upload_spool":
                        res = self._repair_spool(name)
                    elif code == "quarantine_expired":
                        res = self._repair_purge()
                    elif code == "anchors_pending_journal":
                        res = self._replay_anchors() if retry_anchors else "skipped: --retry-anchors not given"
                    else:
                        res = "skipped: no repair defined"
                except Unavailable:
                    raise
                except Exception as e:  # noqa: BLE001 - one failing item never stops the others, and is reported
                    res = f"error: {type(e).__name__}: {e}"[:200]
                actions.append({"code": code, "name": name, "result": res})
            after = self.check(verify_hashes=verify_hashes, case_id=case_id)
            return {"repair": actions, "after": after}
        finally:
            os.close(lockfd)

    def _must_not_be_referenced(self, eid: str) -> Optional[str]:
        ref = self._reference(eid)
        if ref is True:
            return "skipped: the database references it now (never touched)"
        if ref is None:
            raise Unavailable("reference status cannot be determined")
        return None

    def _repair_orphan(self, eid: str) -> str:
        why = self._must_not_be_referenced(eid)
        if why:
            return why
        owners = [(p, rec, v) for p in sorted(self.store.incoming.glob("*.intent")) for rec, v in [self._verdict(p)] if rec and rec.get("evidence_id") == eid]
        if not owners or any(v != "dead" for _, _, v in owners):
            return "skipped: ownership is not provably dead any more"
        self._audit("store_orphan_quarantine_started", eid, {"owner": owners[0][1]})
        dst = self.store.quarantine_object(eid, {"reason": "orphan_dead_owner", "owner": owners[0][1], "node": self.host, "retention_days": self.quarantine_days})
        for p, _, _ in owners:
            if not p.with_suffix(".part").exists():          # an intent that still has staged bytes is removed together with them (stale_staging_part)
                p.unlink(missing_ok=True)
        self._audit("store_orphan_quarantined", eid, {"quarantine": dst.name})
        return f"quarantined as {dst.name}"

    def _intent_dead(self, p: Path) -> bool:
        return self._verdict(p)[1] == "dead"

    def _repair_staging(self, part_name: str) -> str:
        part = self.store.incoming / part_name
        intent = part.with_suffix(".intent")
        if not part.is_file() or part.is_symlink() or not self._intent_dead(intent):
            return "skipped: ownership is not provably dead any more"
        self._audit("store_staging_removed", part_name, {"bytes": part.stat().st_size})
        part.unlink(missing_ok=True)
        intent.unlink(missing_ok=True)
        return "removed"

    def _repair_intent(self, name: str) -> str:
        p = self.store.incoming / name
        rec = owner.read_file(p)
        if rec is None or not self._intent_dead(p):
            return "skipped: ownership is not provably dead any more"
        eid = rec.get("evidence_id")
        if isinstance(eid, str) and _is_uuid(eid) and (self.store.objects / eid).is_dir() and self._reference(eid) is False:
            return "skipped: its orphan object is handled first"
        p.unlink(missing_ok=True)
        return "removed"

    def _repair_spool(self, name: str) -> str:
        if self.upload_dir is None:
            return "skipped: no upload directory configured"
        d = self.upload_dir
        base = d / (name[:-6] if name.endswith(".owner") else name)
        side = d / (base.name + ".owner")
        if base.is_symlink() or self._verdict(side)[1] != "dead":
            return "skipped: ownership is not provably dead any more"
        self._audit("store_upload_spool_removed", base.name, {"bytes": base.stat().st_size if base.is_file() else 0})
        base.unlink(missing_ok=True)
        side.unlink(missing_ok=True)
        return "removed"

    def _repair_purge(self) -> str:
        def is_ref(eid):
            return self._reference(eid)
        purged, kept = self.store.purge_quarantine(self.quarantine_days * 86400.0, is_ref)
        for n in purged:
            self._audit("store_quarantine_purged", n, {"retention_days": self.quarantine_days})
        return f"purged {len(purged)}; kept {len(kept)}"

    def _replay_anchors(self) -> str:
        lines = self.anchors.journal_read()
        done, left = [], []
        cache: dict = {}
        for d in lines:
            chain, seq, h = d["chain"], d["seq"], d["hash"]
            try:
                if chain == "audit":
                    entries = cache.setdefault(chain, self.repo.audit_chain())
                elif chain.startswith("custody-") and _is_uuid(chain[8:]):
                    entries = cache.setdefault(chain, self.repo.custody_chain(chain[8:]))
                else:
                    left.append((chain, seq, "unknown chain"))
                    continue
            except Exception as e:  # noqa: BLE001
                raise Unavailable(f"database unreadable: {type(e).__name__}") from e
            by = {e.seq: e.entry_hash for e in entries}
            if by.get(seq) != h:
                left.append((chain, seq, "database entry missing or different from the journaled hash"))
                continue
            if not verify_chain(entries).ok:
                left.append((chain, seq, "chain does not verify"))
                continue
            try:
                have = dict(self.anchors.read(chain))
            except ValueError:
                left.append((chain, seq, "anchor log corrupt"))
                continue
            if seq in have:
                (done if have[seq] == h else left).append(d if have[seq] == h else (chain, seq, "anchor conflict"))
                continue
            try:
                self.anchors.append(chain, seq, h)
            except OSError as e:
                left.append((chain, seq, f"anchor write failed again: {e.strerror}"))
                continue
            done.append(d)
        if done:
            self.anchors.journal_remove(done)
        self._audit("store_anchor_replay", "anchors", {"replayed": len(done), "left": len(left)})
        return f"replayed/acknowledged {len(done)}; left {len(left)}" + (f" ({left[:3]})" if left else "")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="argus_core.storecheck", description=__doc__.split("\n\n")[0])
    ap.add_argument("--repair", action="store_true", help="conservative, audited repair (default: read-only report)")
    ap.add_argument("--retry-anchors", action="store_true", help="with --repair: replay journaled anchor writes after verifying them against the database")
    ap.add_argument("--verify-hashes", action="store_true", help="also re-hash every stored object (slow; read-only)")
    ap.add_argument("--case", default=None, help="limit the database->store and custody-chain checks to one case")
    ap.add_argument("--upload-dir", default=None, help="API upload spool directory (default ARGUS_API_UPLOAD_TMP_DIR or <data dir>/upload-tmp)")
    ap.add_argument("--quarantine-days", type=int, default=None, help="orphan-object retention (default ARGUS_STORE_QUARANTINE_DAYS or 14; 1..365)")
    a = ap.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    try:
        if a.retry_anchors and not a.repair:
            raise ConfigError("--retry-anchors needs --repair")
        from .auth import UnconfiguredAuthenticator
        from .config import Config
        from .service import EvidenceService
        env = os.environ
        days = a.quarantine_days if a.quarantine_days is not None else int(env.get("ARGUS_STORE_QUARANTINE_DAYS", "14") or 14)
        if not 1 <= days <= 365:
            raise ConfigError("quarantine days must be 1..365")
        core = Config.from_env()
        up = a.upload_dir or env.get("ARGUS_API_UPLOAD_TMP_DIR") or str(core.data_dir / "upload-tmp")
        try:
            svc = EvidenceService.from_config(core, lambda repo: UnconfiguredAuthenticator(), inprocess_analysis=False)
        except Exception as e:  # noqa: BLE001
            raise Unavailable(f"database unreadable: {type(e).__name__}") from e
        chk = StoreChecker(svc, upload_dir=Path(up), quarantine_days=days)
        if a.repair:
            out = chk.repair(retry_anchors=a.retry_anchors, verify_hashes=a.verify_hashes, case_id=a.case)
            rep = out["after"]
        else:
            out = rep = chk.check(verify_hashes=a.verify_hashes, case_id=a.case)
        print(json.dumps(out, indent=1, sort_keys=True, default=str))
        return EXIT_OK if rep["consistent"] else EXIT_FINDINGS
    except Unavailable as e:
        print(json.dumps({"consistent": False, "error": str(e), "repaired": False}), file=sys.stderr)
        return EXIT_UNAVAILABLE
    except ArgusError as e:
        print(f"refusing to run: {e}", file=sys.stderr)
        return EXIT_UNAVAILABLE


if __name__ == "__main__":
    sys.exit(main())
