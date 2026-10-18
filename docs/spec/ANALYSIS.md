# Analysis workflow (Phase 3)

Status: implemented and tested on this branch for ONE tool (ExifTool) and six file kinds. Everything else is planned.

## Workflow (`EvidenceService`)
1. `create_case` (creator becomes a member) -> `grant_case_access` / `revoke_case_access` (creator or admin only).
2. `ingest` (Phase 1: streaming hashes, read-only storage, custody + audit chain).
3. `run_analysis(evidence_id, tool)`:
   1. authorization incl. case membership;
   2. tool must be INTEGRATED (registered adapter) and its binary must probe successfully (real version read);
   3. `open_for_analysis` = fresh SHA-256 verification (`pre_job`), fail-closed, quarantines on mismatch;
   4. `identify` the file by magic bytes (name never trusted); the adapter must accept the detected kind;
   5. the evidence is COPIED into a private 0700 temp dir under a fixed name (`input.<ext>`): the original path and
      the original file name never reach the tool;
   6. `run_isolated` (see below); 7. fresh verification (`post_job`);
   8. if post-verification fails the run is stored as `invalid_integrity` with NO observations and the item stays
      quarantined; timeouts, output-limit hits and signal kills are stored with their status and NO observations;
   9. `record_analysis`: run + observations + a custody event `analyzed` + an audit entry, in one transaction.
4. Observations (tool output, verbatim JSON) are immutable. A **finding** is an analyst statement:
   `classification` = `observation` (must cite >= 1 observation of the same case) or `hypothesis`.
   Status `verified` requires: classification `observation`, cited observations, and a `confirmed` review by a
   principal other than the author (latest review wins). Hypotheses are never verified. Authors cannot review.
5. `generate_report` builds the report only from recorded data; JSON is authoritative (canonical JSON, sha256 stored);
   `render_report_pdf` renders from the stored JSON and prints that sha256. Stored content is re-hashed on every read.

## Isolation: what it is and is not (`analysis/runner.py`)
Provided and tested: absolute argv, no shell; minimal environment; stdin closed; RLIMIT_CPU/AS/FSIZE (FSIZE also caps
stdout and any file written) and no core dumps; wall-clock timeout with SIGKILL of the whole process group (a
grandchild is killed); no network (`unshare --net`; the runner REFUSES to run without it unless the caller opts out,
and the opt-out is recorded in the run as `network_isolated=false`, which the report lists as a limitation).

NOT provided: seccomp, mount/PID/user namespaces, chroot, a separate unprivileged user, RLIMIT_NPROC. A tool exploited
through a hostile file still runs as the service user. Production needs a container/VM or a dedicated unprivileged user
with a read-only root and its own filesystem view. Do not run this on a host holding secrets the service user can read.

## Tool framework
`analysis/adapter.ToolAdapter`: `probe()`, `build_argv()`, `parse()`, supported kinds, limits. A tool is "integrated" only
if an adapter is registered in `analysis/registry.py`. Integrated: **exiftool** (jpeg, png, gif, tiff, webp, pdf) **qpdf** (pdf; Phase 9) and **sleuthkit** (`fls`, raw ext2/3/4 images; Phase 10).
Planned, NOT integrated (no execution, parsing or tests): Volatility 3, YARA, TShark, Sleuth Kit, Autopsy, Plaso, KAPE,
FTK Imager. `tools` (CLI) / `tool_status()` report this; asking to run a planned tool is refused.
Platform notes (unverified): KAPE and FTK Imager are Windows-only proprietary tools and cannot be bundled; Autopsy is a
Java GUI platform, so its integration route (headless? via its Sleuth Kit core?) is undecided.

## Case isolation (`service._authorize`)
Every operation on a case, evidence, run, finding or report requires explicit membership (latest grant/revoke event wins;
events are append-only). Unknown ids and non-membership both give `access denied`; both are audited (`authz_denied`,
with a reason). Admins keep oversight of integrity (verify, custody read/verify, audit verify) and access administration on
every case but cannot open evidence, run analysis, read findings/observations or generate reports without being members.
Limits: the grantee is not checked against any user directory (none exists); only the case creator or an admin can
change membership; the creator cannot be revoked.

## Sleuth Kit adapter (Phase 10)
Design and the evaluation of the alternatives: `docs/spec/PHASE10_DESIGN.md`. Command inside the sandbox: `/opt/fls/fls -f ext -r -p -m / <image>` (explicit argv; the filesystem type is forced); version probe `fls -V` (`The Sleuth Kit ver X.Y.Z`). Profile `sleuthkit-fls`, limits 120 s wall/CPU, 2 GiB, 64 MiB output. New file kind `ext_fs` = a raw image whose ext superblock magic 0xEF53 sits at offset 1080 (i.e. ONE filesystem starting at byte 0).
- **Supported:** raw ext2/3/4 filesystem images. **Not supported (refused as `unsupported_file_type`, never guessed):** partitioned disk images (kind `mbr_disk` is only given to `sleuthkit_mmls`; listing files inside a partition is not implemented), E01/AFF/VMDK/VHD containers, NTFS, FAT/exFAT (FAT stores local time without a zone), HFS+/APFS, encrypted volumes, journal replay.
- **Output:** the body file (`MD5|name|inode|mode|UID|GID|size|atime|mtime|ctime|crtime`). Lines are parsed from the right (the name may contain `|`). ANY line that does not fit makes the run `failed` with the line number; nothing is skipped silently. Observations: `fls:entry:<n>` (JSON of the parsed fields, kind `metadata`), `fls:summary`, `fls:warnings` (kind `tool_message`); the raw stdout is kept byte for byte. Caps: 10 000 entries (flagged `truncated`, the rest of the output is still validated), 8192 characters per entry.
- **Honest limits of the format, observed with the real tool:** control characters in names are printed as `^` (lossy); invalid UTF-8 names are kept escaped in the observation and produce NO graph artifact; ` (deleted)` is a suffix, so an allocated file whose own name ends in it is reported with `deleted_marker` (the printed text is kept in `printed_name`); a time of 0 means "not recorded" and is omitted (a genuine 1970-01-01 cannot be told apart); no file content is read or hashed (no MD5/SHA); a TRUNCATED or partly corrupt image can still list a partial tree with exit 0, because `fls` does not report it, so a successful run is NOT proof the listing is complete; timestamps are the filesystem's, which any process with the right privileges can set (they are not evidence of when something happened).
- Tested with The Sleuth Kit 4.14.0 built from source (docs/LICENSE_MATRIX.md); other versions untested (the fixture drift test reports format changes).

## What `fls` exit status 0 does and does not establish (Phase 11)
Measured with the real tool on real damaged images (tests/integration/test_sleuthkit_quality.py, fixtures `tests/fixtures/sleuthkit/q_*`). Exit 0 establishes ONLY that `fls` ran to the end without a fatal error and printed lines our parser accepts. It does NOT establish that the listing is complete, that every directory was readable, that names are intact, or that any timestamp is correct. Observed: a zeroed directory block, a zeroed root directory and a garbage-filled directory block all exit 0 with an EMPTY stderr and a shorter (or empty) listing; lost directories surface only as `/$OrphanFiles/OrphanFile-<inode>` placeholders; a changed inode mtime is indistinguishable from a real one.
- **`fls:quality` observation** (adapter v2, persisted for every completed run; computed by `parse_with_input` from the private working copy, in the worker and in-process): `listing_quality` = `no_issue_detected` | `uncertain` | `known_incomplete`; `completeness_verified` is ALWAYS `false`; `reasons` (code, severity `info`/`uncertain`/`incomplete`, detail); `checks` (the numbers used). `no_issue_detected` means "none of THESE checks fired", not "complete".
- **Checks:** superblock inode accounting (allocated non-reserved inodes per the superblock vs inodes reached by the listing: shortfall = `known_incomplete`, excess = `uncertain`); image shorter/longer than the size the superblock declares; journal `needs_recovery`; error state; orphan processing; `/$OrphanFiles` placeholder entries; any stderr text; superblock unreadable; INCOMPAT features this project never exercised against a real image; entry cap exceeded (`known_incomplete`). Fatal tool errors fail the run (exit 1 = no observations).
- **Deliberately NOT detected (tested as such):** a changed timestamp or size on a still-valid inode; any corruption that leaves the counters consistent; contents of files. Do not read `no_issue_detected` as integrity.
- **Where it shows:** the observation (API `/v1/analyses/{id}/observations`), the attribute `listing` of every `filesystem_timestamp` artifact (schema 3), and a per-run limitation line in every report ("quality '<q>' ... Completeness of the listing is NOT verified"); runs recorded before Phase 11 are reported "NOT assessed". History is preserved: normalizer `sleuthkit-fls` is now v2, so earlier graph runs show `stale` (`version_changed`) and the old rows become `superseded` but are kept.

## Sleuth Kit `mmls` adapter (Phase 11, tool `sleuthkit_mmls`)
Command in the sandbox: `/opt/mmls/mmls -t dos -i raw <image>` (volume system and image type forced); version probe `mmls -V`. Profile `sleuthkit-mmls`, 60 s, 1 GiB, 1 MiB output. New file kind `mbr_disk` = sector 0 carries 0x55AA, every boot flag is 0x00/0x80, at least one entry has a type and a non-zero length, no entry is 0xEE, and the sector is not a FAT/NTFS boot sector. An image that is also an ext filesystem is classified `ext_fs` and noted AMBIGUOUS.
- **Supported:** the DOS/MBR partition table (primary entries; extended chains as walked by mmls but flagged `uncertain`), listed as observations `mmls:header`, `mmls:row:NNN`, `mmls:summary`, `mmls:quality`, `mmls:warnings`; graph artifact type `disk_partition` (schema 4). **Not supported (refused as `unsupported_file_type` or not claimed):** GPT (a protective MBR is refused), BSD/Sun/Mac labels, 4096-byte sectors (512 is assumed and says so), E01 and other containers, deleted/hidden partitions, and **listing the files inside a partition** (only a bare ext image is accepted by `sleuthkit`; a partitioned disk given to `sleuthkit` is refused).
- **Measured with the real tool:** overlapping primary partitions exit 0 silently; a zero-length entry is silently dropped; a partition ending beyond a truncated image is listed normally; a partition starting beyond the image, an invalid signature and a truncated table are fatal (exit 1). The parser rejects the whole output on any malformed header/row (inconsistent start/end/length, out-of-sequence index, control characters, more than 512 rows).
- **`mmls:quality`:** `table_quality` (same three values, `completeness_verified` always false) from an independent read of the four MBR entries: `table_disagreement` (`known_incomplete`), `zero_length_entry`, `partition_overlap`, `partition_beyond_image`, `extended_partition`, `tool_warnings`, `mbr_unreadable` (`uncertain`); info only: `sector_size_assumed_512`, `linux_type_without_ext_magic` (the partition type code is a label, not proof of content). `not_covered` lists what was not checked.
- Tests: real `mmls` on hand-assembled MBR images with genuine ext4 partitions (the MBR is written by `tests/support_mmls_fixtures.py`, not by fdisk: a labelled simplification), recorded in `tests/fixtures/mmls`; unit tests with SYNTHETIC malformed output; real runc worker tests in both seccomp modes; graph and API tests, also on PostgreSQL 16 with split roles.

## qpdf adapter (Phase 9)
Command inside the sandbox: `/opt/qpdf/qpdf --json --json-key=qpdf <input>`; version probe `qpdf --version` (first line `qpdf version X.Y.Z`). Profile `qpdf-structure`, limits 60 s wall, 60 s CPU, 2 GiB, 32 MiB output. Exit 0 = ok; 3 = warnings (JSON still printed; warnings kept as one `tool_message` observation `qpdf:warnings`); 2 = error (encrypted without password, unrecoverable damage) = run `failed`, no observations, error text kept. Observations (verbatim JSON values): `qpdf:pdfversion`, `qpdf:maxobjectid`, `Trailer:<Key>` for every trailer key, `Info:<Key>` for every key of the Info dictionary the trailer references; caps 2000 observations / 8192 chars per value. The raw JSON is kept as the run's raw output. Located via `ARGUS_QPDF_PATH` or `PATH`; never vendored. Tested with qpdf 11.9.0 (Ubuntu 11.9.0-1build1) on real runc in both seccomp modes. Other versions are untested (fixture drift test warns when the format changes).

## ExifTool adapter
Command: `exiftool -j -G1 -a -struct <private copy>` (family-1 group names, duplicates kept, structures kept). Values are
stored as the JSON ExifTool printed (print-converted, not raw numbers). Limits: 5000 observations per run and 8192
characters per value (truncation is flagged on the run). `ExifTool:Error` marks the run `failed`; warnings are kept as
`tool_message` observations. Located via `ARGUS_EXIFTOOL_PATH` or `PATH`; a Perl-script installation is run through `perl`.
Tested with ExifTool 13.59 (Perl script cloned from github.com/exiftool/exiftool). Other versions are untested.

## Reports
Contents: case metadata and members; per evidence: ids, SHA-256/SHA-1/MD5, size, state, source, integrity checks, custody
history + chain verification result, analysis runs (tool, version, path, adapter version, timestamps, exit code, detected
type, limits, hashes before/after, command, errors) with observations; findings with classification, status, cited
observations and reviews; tools and versions; limitations (evidence not analysed, failed/truncated runs, quarantine, failed
chains, "no verified findings is not 'clean'", isolation caveats, dev-identity caveat). PDF limits: DejaVu Sans glyphs only
(no Arabic shaping / RTL layout), at most 60 observations per run printed (all are in the JSON).

## Data model
Migration `0002_analysis_workflow.sql`: `case_access_events`, `analysis_runs`, `observations`, `findings`,
`finding_observations`, `finding_reviews`, `reports`. All append-only (row + TRUNCATE triggers); the app role gets
SELECT/INSERT only (`deploy/postgres/grants_api.sql` / `grants_worker.sql`). Verified on PostgreSQL 16 via psql and PREPARE of every emitted
statement; the Python `PostgresRepository` itself still has NOT been run with a real driver.

## Known limitations
- No authentication (Phase 2 limit); identities in the CLI are asserted by the dev authenticator.
- No web API/UI: "review in the application" is available through the service API and CLI (`findings`, `observations`).
- Anchors are a local file, not an independent boundary (unchanged).
- Evidence is copied for analysis: needs free disk equal to the file size per concurrent run; no deduplication.
- One tool, six kinds. No archive expansion, no derived evidence, no job queue (analysis runs synchronously).
- The membership/permission checks and the repository both enforce "author cannot review" (defense in depth), but a DB
  trigger for it does not exist.


## Phase 6 note: where analysis runs now
`EvidenceService.run_analysis` (rlimits + `unshare --net`, NOT a sandbox) remains for the CLI/development and is disabled with
`inprocess_analysis=False` (the API and the worker both construct the service that way). Server-side execution is the job queue plus the
worker in `docs/spec/WORKER.md`: the same verify -> identify -> copy -> run -> verify -> record sequence, but the tool runs in a per-job runc
container, results and job state are recorded in one transaction, and tool availability is reported by workers.
