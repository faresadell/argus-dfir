# Capability Registry and Analyzer Contract v1 (Phase 19, hardened in Phase 19.1)

## Purpose
A capability claim ("ARGUS can do X with tool Y") must be traceable to recorded test results, bound to the exact code and data they were produced
against, and must never be stronger than that evidence. The registry is **generated** (never hand-edited), shipped with the release, and read
by the API and by reports. It is advisory: it never blocks or changes an analysis.

Nothing here is a certification. `tested` means the mapped tests passed; it does not mean the tool output is forensically correct.

## Analyzer contract v1 (`argus_core/analysis/contract.py`, `descriptors.py`)
A *description* of an integrated `ToolAdapter` plus a conformance check. It changes **no** run-time behaviour (parsers, `build_argv`, normalizers,
artifact ids/fingerprints and timeline semantics are exactly those of Phase 18; proven by `tests/unit/test_analyzer_contract.py` against digests captured
from the unmodified Phase 18 code, `tests/fixtures/golden/baseline_phase18.json`).
- **Declared** (descriptors.py): capability ids (`<domain>.<subject>.<operation>`), observation key patterns, normalizer names, artifact types, output mode (`buffered` only; streaming is not part of v1).
- **Derived from the adapter object** (never copied): adapter version, accepted kinds, input form, limits, profile, cross-check availability, normalizer versions.
- The descriptor is hashed canonically (`descriptor_sha256`). Run statuses are the six enforced by the database; the contract adds none. Cancel, lost lease and worker shutdown record no run.
- Coverage (`compute_coverage`) is derived from already-recorded observations; nothing is persisted. `completeness_verified` is never inferred.

## Files (`capabilities/`)
| File | Role | Written by |
|---|---|---|
| `evidence_map.json` | per capability: adapter, `declared_ceiling`, mapped tests with class, origin and (ground truth only) `basis` + `claim`, limitations | humans (reviewed) |
| `fixtures.json` | fixture manifest: origin, **expected** tool version, `independent` | humans (reviewed) |
| `dependencies.json` | explicit per-capability source-dependency manifest (see "Dependency manifest") | humans (reviewed, validated) |
| `evidence.json` | canonical projection: outcome per mapped test, component digests, and `environment` (OBSERVED tool versions, python minor version). No timestamps, durations or git state | `scripts/run_capability_tests.py` |
| `provenance.json` | volatile facts of the evidence run: time, durations, platform, failure text, `source_commit`, `tree_clean_at_start`, `dirty_paths`, `require_clean`. Not covered by any digest | `scripts/run_capability_tests.py` |
| `registry.json` | derived status per capability | `scripts/capability_registry.py generate` |
| `registry.sha256` | sha256 of registry.json | same |

Generation is deterministic: the same inputs and the same observed environment give byte-identical `evidence.json`/`registry.json` (tested). Changing `provenance.json` alone changes nothing.
Environment-specific fields: `evidence.json.environment` (observed tool versions, python minor version) is part of the evidence on purpose, so evidence recorded with other tool versions is a different evidence file; `provenance.json` (time, commit, platform, durations) is deliberately outside every digest.

## One definition of every status and evidence type
This section is the single contract; the code (`capgen.derive_capability`, `capgen.validate_inputs`), the API schema descriptions, the report text and the tests follow it.

### Evidence types (a mapped test has exactly one `class`)
| class | meaning | counts toward |
|---|---|---|
| `ground_truth` with `basis` | the expected value is NOT the tool's own output. A mandatory narrow `claim` states what is established. `basis`: `builder_inputs` (expected values come from the inputs the builder used to construct the fixture; needs `origin: builder`), `independent_computation` (hand-computed expected values; synthetic strings), `independent_source` (a fixture produced by something other than ARGUS's builders/tools, marked `independent` in `fixtures.json`) | `partial` needs >= 1 passing `builder_inputs` or `independent_source`; `supported` needs >= 1 passing `independent_source` |
| `regression` | compared with recorded tool output or the golden digest. `golden: true` marks the single test comparing the adapter's output with the Phase 18 golden. Never ground truth, whatever the fixture | `tested` (golden only) |
| `integrity` | a safety property (the image is not modified, a view is read-only and bounded). It says nothing about whether the parsed result is correct | nothing |
| `tool_consistency` | compares the tool's output with a view/value built by the same implementation. Not independent | nothing |
| `internal_consistency` | two outputs of the same pipeline agree | nothing |
| `hostile` | malformed/hostile input handled without crash or invented data (robustness) | `partial` needs >= 1 |
| `parity` | agreement with an INDEPENDENT implementation | `partial` and `supported` need >= 1 |
| `limitation` | documents a limit that is NOT detected; an open one blocks `supported` | blocks |
Origins: `builder`, `independent`, `recorded` (tool output), `synthetic`. `recorded` can never be ground truth; synthetic fixtures are never independent. `validate_inputs` rejects every misclassification (recorded ground truth, ground truth without basis or claim, `independent_source` without an independent fixture, `builder_inputs` without a builder origin, `basis`/`claim` on a non-ground-truth test, zero or several golden tests, a golden test that is not `regression`, empty limitations, unknown class/origin); the checks are tested.
`registry.json` records `evidence_basis`, the count of PASSING tests per type (`builder_ground_truth`, `computed_ground_truth`, `independent_ground_truth`, `golden_regression`, `recorded_regression`, `integrity`, `tool_consistency`, `internal_consistency`, `hostile`, `parity`, `limitation`), so the API and reports describe what the evidence actually is.

### Status lattice
`unverified < tested < partial < supported`, plus `failed` and `unsupported`.
1. Evidence can only lower or hold a status; the declared ceiling can only lower it; stale, missing, skipped or unmapped evidence never raises it.
2. `tested`: the adapter's golden regression test passed and no mapped test failed or is stale. It does NOT say the output is analytically correct.
3. `partial`: `tested` + a passing parity test + a passing non-synthetic `ground_truth` test (`builder_inputs` or `independent_source`) + a passing `hostile` test + non-empty limitations + no mapped test left unrun.
4. `supported`: `partial` + a passing `independent_source` ground-truth test + an `attestation` in the evidence map + no open `limitation` test. Never assigned otherwise.
5. `status = min(derived_status, declared_ceiling)`; `derived_status` is what the evidence alone allows. Every capability ships with `declared_ceiling = "tested"`; raising a ceiling needs explicit approval. No capability is `partial` or `supported`.
6. Reasons per capability: `ceiling_applied` (derived status was above the ceiling), `no_parity_test`, `no_builder_ground_truth`, `no_hostile_test`, `no_limitations`, `no_independent_ground_truth`, `no_attestation`, `open_limitation`, `tests_not_run`, `stale_evidence`, `test_failed`, `runtime_mismatch`.

### Reconciliation with the earlier documented contract (Phase 19.1, audit finding F2/F3)
The pre-Phase-19 documents describe parity with the reference tool as a test-kit check feeding the registry (PLUGIN_CONTRACT.md, "Plugin Test Kit") and make the registry the only source of support statements (ADR 0009); they require evidence above plain "tested". The Phase 19 implementation allowed `partial` without any parity test, which is weaker. Phase 19.1 adopts the stricter reading: **`partial` requires parity**. Because no parity test exists, `derived_status` is `tested` for all five capabilities, no `ceiling_applied` reason appears, and the registry/API/report never say the evidence would justify `partial`. The documents do not define `supported` beyond the above; it remains unassigned. Decision not made by this phase: what independent implementation could serve as parity reference for each tool.

### The five capabilities (evidence review, Phase 19.1)
| capability | status / ceiling | ground-truth claims (builder inputs / hand-computed) | reclassified |
|---|---|---|---|
| `metadata.exiftool.extract` | tested / tested | 2 / 0 | - |
| `structure.qpdf.json` | tested / tested | 1 / 2 (date parsing strings are hand-computed) | - |
| `disk.sleuthkit_mmls.mbr_table` | tested / tested | 1 / 0 (partition table written from the builder's layout) | - |
| `disk.sleuthkit.fls_listing` | tested / tested | 1 / 0 (one live run through the adapter, network isolation) | "the tool never modifies the image" -> `integrity`; "states on ext2/3/4 match the tool output" -> `internal_consistency` |
| `disk.sleuthkit_fls_partition.listing` | tested / tested | 2 / 0 (known entries, two partitions) | "view bytes read-only/untouched" -> `integrity`; "offset equals the bounded view" -> `tool_consistency` |
Every ground-truth claim is narrow (the construction inputs named in the test); none establishes broad format coverage or real-world correctness. No parity test and no independent fixture exist for any capability. Golden and recorded fixtures are tool output.

## Dependency manifest (Phase 19.1, audit finding F1)
Audit result at Phase 19: a mutation of `parse_pdf_date` in `graph/normalize.py` made a qpdf test fail while `check` still passed; `partition.py` and `runner.py` were not tracked, and the old `adapter_code`/`normalizer_code` digests did not cover shared helpers. They are replaced by `dependencies` (explicit manifest `capabilities/dependencies.json`), validated by `capgen.validate_inputs`.
- An entry is `file:<path>` (sha256 of the bytes; any edit, even a comment, changes it) or `symbols:<file>[roots]` (closure over the module-level definitions of the SAME file that the roots reference, transitively; digest over `ast.dump`, so comments and formatting are ignored while code and docstrings count).
- `shared` entries (adapter base, filetype, runner, graph schema, timeutil, models, `NormalizationNote`, `RunInput`) apply to every capability; per-capability entries name its adapter module, its normalizer closure and the modules it executes (e.g. the partition capability: `partition.py`, `mmls.py`, `sleuthkit.py`).
- The component `dependencies` maps entry -> digest, so a stale capability names the exact entry (`dependencies:file:...`). Only that capability becomes `unverified`; `check` fails until the evidence is regenerated.
- `test_code` covers the mapped test files plus the support modules they import (traced from the import graph); `fixtures`, `golden` and `descriptor` as before.
What is demonstrated: (1) `tests/integration/test_capability_dependency_trace.py` profiles every mapped test and fails if a function of `argus_core` executed by it is not covered by the capability's entries (with a negative control); (2) `tests/unit/test_capability_dependencies.py` mutates one file at a time in a scratch copy and asserts the EXACT set of stale capabilities, e.g. `parse_pdf_date` -> {qpdf}; `partition.py` -> {partition}; `runner.py`, `models.py`, `RunInput` -> all five; `mmls.py` -> {mmls, partition}; `sleuthkit.py` -> {fls, partition} (a changed `parse_version` also {mmls}); an unrelated file, a new untracked file or `provenance.json` -> none.
What it does NOT cover (so complete dependency tracking is NOT claimed): the Python standard library and installed packages; code reached by dynamic dispatch or string `getattr`; code paths no mapped test executes (the trace proves only executed paths); the worker, the sandbox/runc profile and the OS tool binaries (versions are recorded as observed, not hashed); `errors.py` (exception classes only); the Python version (`ast.dump` text can differ between minor versions, which fails closed as stale; the evidence records the python minor version). Whole-file entries are byte-sensitive (a comment-only edit counts); symbol closures are not.

## Fail-closed matrix
| Situation | Behaviour |
|---|---|
| A. registry file missing, unreadable, invalid, `registry.sha256` mismatch, or `evidence_sha256` not the sha256 of `evidence.json` | `GET /v1/capabilities` = **200**, `capabilities: []`, `registry.state: "unavailable"` with `problems`; reports state the registry is unavailable and make no claim; no fallback to a default or cached copy; unrelated API errors and functions are unaffected |
| B. evidence stale (a component changed since it was recorded) | that capability is `unverified` with `stale_components` (`--check` fails until regenerated) |
| B′. run time: adapter descriptor differs from the registry's | that capability is reported `unverified` (`runtime_mismatch`); analysis is never blocked |
| B″. a run's adapter version or tool version is not the one the evidence/fixtures cover | the **run** is labelled `unverified` in report v3 (`capabilities.run_labels`); nothing else changes |
| C. a mapped test failed in the recorded evidence | `failed` |

Run-time verification covers the descriptor digest only; the full check is `scripts/capability_registry.py check`. The rootfs digest is **not** covered (no sandboxed-execution test is mapped).

## API and reports
`GET /v1/capabilities` (Bearer; same authentication as `/v1/tools`). Report format v3 adds the `capabilities` section (tools used, run labels). Reports stored as v1/v2 are never rewritten and stay readable, verifiable and renderable.
The directory is `ARGUS_CAPABILITY_DIR`, default `<repository>/capabilities` computed from the module location (independent of the working directory).
The worker and the sandbox never import the registry (tested); `golden.py` and `capgen.py` are build-time only.

## Provenance and release flow (audit finding F4)
- `scripts/run_capability_tests.py` records `source_commit`, `tree_clean_at_start` and `dirty_paths` (untracked files count) in `provenance.json`; `--require-clean` refuses to run (exit 3) on a dirty tree. If git is unavailable the state is recorded as unknown (`null`), which `--require-clean` refuses and `check --strict` flags.
- `evidence.json.environment.observed_tool_versions` holds versions DETECTED by running the tools (exiftool, qpdf, fls, mmls, mke2fs): `{"version": "..."}`, or `{"version": null, "reason": "..."}` when the tool is missing or its version cannot be read. Nothing is filled in by hand. The versions the fixtures were recorded with are the separate, human-declared `fixtures.json` values (`fixture_tool_versions` in the registry); `observed_tool_versions` and `observed_tools_undetected` are the detected ones.
- `check` verifies consistency of the files with the current tree. It prints that the files are unsigned: a passing check proves nothing was edited out of step, NOT that the recorded tests ran. `check --strict` makes provenance problems fatal (a dirty run, no commit, an undetected tool, no observed versions).
- Release flow: (1) commit code, tests and docs so the tree is clean; (2) `python3 -I scripts/run_capability_tests.py --require-clean`, then `python3 -I scripts/capability_registry.py generate`; (3) commit only the `capabilities/` outputs; (4) `check --strict` and the full regression on that final commit. Because the outputs are committed afterwards, `source_commit` names the code commit and only `capabilities/` differs between it and the final HEAD.
- Run-time labels (`label_run`) compare a run's tool version with the OBSERVED versions of the evidence run.

## Commands
```
python3 -I scripts/run_capability_tests.py --require-clean   # runs the mapped tests, rewrites evidence.json and provenance.json
python3 -I scripts/capability_registry.py generate
python3 -I scripts/capability_registry.py check [--strict]   # exit 1 on any inconsistency or stale evidence
```

## Not implemented / limits
- No parity test and no independent ground-truth fixture exist; therefore no capability can exceed `tested`.
- Recorded fixtures are tool output (expected ExifTool 13.59, qpdf 11.9.0, The Sleuth Kit 4.14.0) over builder-made files and images; they are not independent ground truth.
- Tests run on the host with the real tools; sandboxed (runc) execution evidence, rootfs digest and per-tool-version matrices are not part of the registry.
- No attestation/signature of the registry or evidence (unsigned; integrity is by sha256 consistency only, which detects accidental or partial edits, not a deliberate rewrite of all files, and does not prove that the tests ran).
- Dependency tracking is partial by construction (see the manifest section). Run-time loading verifies the descriptor digest only; dependency digests are verified by `check`.
- Test scope of Phase 19.1: the unit, integration, API and report tests for the registry ran on SQLite-backed fixtures where a database is involved; they are NOT PostgreSQL evidence. PostgreSQL coverage is claimed only for the groups run with `ARGUS_REQUIRE_POSTGRES=1` as recorded in the phase report.
- The long-term target (21 forensic modules, release gate on `unverified` entries, UI support pages) is not implemented.
