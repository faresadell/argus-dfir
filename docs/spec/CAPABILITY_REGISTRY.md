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
| `tools.json` | the external executables the mapped tests run, with role (`analyzer` / `fixture_builder`) and the repository use that requires each; the capability -> tool mapping is `observed_tools` in `evidence_map.json` | humans (reviewed, validated; mapping proven by `tests/integration/test_capability_tool_trace.py`) |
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

### Original contract, current implementation and deferred requirements (Phase 19.1, audit finding F2/F3)
**Where the original contract is.** It was written before any analyzer was integrated and is identical at `18d5239` (master) and at Phase 18 (`33266759`); it is part of the repository history, not something introduced by Phase 19:
- `docs/spec/CAPABILITY_REGISTRY.md` (original text, quoted below): purpose, record, Rules 1-5 and the release gate. This is where `supported` and `partial` are defined.
- `docs/adr/0001-0009-decisions.md`, ADR 0009: Supported/Partial/Unsupported status is generated from CI test results and is the only source for UI support pages and report limitation text.
- `docs/spec/PLUGIN_CONTRACT.md`, "Plugin Test Kit": the kit checks, among others, hostile-input handling and parity with the reference tool, and "passing results feed the Capability Registry"; a plugin's `declared_support` is informational only.
- `README.md` (rule 3: no format or feature is documented as supported before a passing test proves it), `docs/STATUS.md` (no module may be marked Supported or Partial until a test proves it) and `docs/THREAT_MODEL.md` T12 (report text is generated from the Capability Registry and findings only).

**Original text, preserved verbatim from `18d5239:docs/spec/CAPABILITY_REGISTRY.md` (the whole file; its headings are shown as written):**
~~~~
# Capability Registry Specification

## Purpose
Single source of truth for what ARGUS supports. Generated from CI test results; never hand-edited.

## Record
```
capability_id            e.g. memory.windows.pslist
module                   one of the 21 modules
subject                  format, artifact type or feature
status                   supported | partial | unsupported
limitations []           precise text, required for partial and unsupported
evidence_of_support []   [{test_id, run_id, tool_version, fixture_id, result, at}]
last_verified_at
```

## Rules
1. `supported` requires at least one passing parity test, one ground-truth test and one hostile-input test
   for that subject, all recorded against the current tool version.
2. `partial` requires the same plus a non-empty limitations list.
3. Any tool or plugin version change resets affected records to `unverified` until tests re-run.
4. Status with no linked passing run is invalid and rejected by the generator.
5. UI support pages, API `/capabilities` and report limitation sections read only from this registry.

## Release gate
The release build fails if any of the 21 modules has no registry entries, or any entry is `unverified`.
~~~~

**What changed in Phase 19 and what Phase 19.1 corrects.** The Phase 19 implementation derived `partial` without a parity test, which is weaker than original Rules 1-2 (both require a parity test). Phase 19.1 restores the parity requirement: **`partial` requires a passing parity test**. No parity test exists for any capability, so `derived_status` is `tested` for all five, no `ceiling_applied` reason appears, and the registry, API and report never say that the evidence would justify `partial`. The original documents DO define `supported` and `partial` (Rules 1-2); nothing in this phase redefines them, it only adds stricter conditions and a lower status.

**Requirement by requirement.**
| original requirement | current implementation | state |
|---|---|---|
| Rule 1: `supported` = parity + ground truth + hostile, against the current tool version | `supported` needs everything `partial` needs (parity, non-synthetic ground truth, hostile, limitations, nothing unrun) and in addition an `independent_source` ground-truth test, an attestation and no open limitation test. No capability reaches it | stricter than the original, not weaker. The "current tool version" part is the Rule 3 row |
| Rule 2: `partial` = the same evidence plus a non-empty limitations list | `partial` = parity + non-synthetic ground truth (builder inputs or independent source) + hostile + non-empty limitations + no unrun test. No capability reaches it | satisfied, with the same Rule 3 caveat for "current tool version" (ground truth is additionally restricted to known inputs or an independent source; tool output never counts) |
| Rule 3: any tool or plugin version change resets affected records to `unverified` until tests re-run | plugin = adapter: an adapter version change alters the descriptor digest (runtime mismatch lowers that capability) and the dependency/test digests (stale evidence). Installed tools: `check --probe-tools` compares the installed versions with the evidence's recorded ones, per capability, and FAILS the release check naming the affected capabilities (see "Tool-version probe"). A RUN made with another tool version is labelled `unverified` in report v3. The registry's `status` field and the API/runtime are NOT lowered by a changed installed tool: nothing probes tools at generation, loading or run time | satisfied for installed tools at the build/release boundary (an explicit, opt-in check); NOT enforced at runtime, and the record itself is not reset |
| Rule 4: a status with no linked passing run is invalid and rejected by the generator | the status is derived only from recorded test results; a capability without a passing golden test is `unverified`, a failed one is `failed`; the only hand-written inputs can lower a status (`declared_ceiling`) or declare `unsupported`; the generator accepts no hand-written higher status and `check` rejects a registry that differs from the derivation | satisfied by construction |
| Rule 5: UI pages, API `/capabilities` and report limitation sections read only from the registry | `GET /v1/capabilities` and the report v3 `capabilities` section read only the registry. The report's other limitation lines are static text in `reporting.py`, not generated from the registry. There is no UI | partially implemented; report limitation text and UI pages are deferred |
| Record fields (`module`, `evidence_of_support[{test_id, run_id, tool_version, fixture_id, result, at}]`, `last_verified_at`, status set supported, partial, unsupported) | `registry.json` has no `module` and no `evidence_of_support` list or timestamps: per-test outcomes are in `evidence.json`, volatile facts (time, commit, platform) are in `provenance.json`, by design, to keep generation deterministic. The status set adds `tested`, `unverified` and `failed` | different representation; not equivalent field for field |
| Release gate: the build fails if any of the 21 modules has no entries or any entry is `unverified` | not implemented. `check` fails on an inconsistent or stale registry (a stale capability becomes `unverified`, so a stale registry does fail), but it does not know the 21 modules and does not fail on an `unverified` entry by itself; only 5 capabilities exist | deferred (listed under "Not implemented / limits") |

**Ambiguities, left unresolved (no policy is invented here).** (1) Rule 2 says `partial` needs "the same plus" limitations, which can be read as `partial` being the same evidence as `supported` with limitations, so that a record with this evidence and limitations is `partial` and one without is `supported`. The implementation instead keeps `supported` strictly above `partial` (extra independent evidence and an attestation) and requires non-empty limitations for every capability. No capability reaches either status, so this affects no shipped status. (2) "The 21 modules" are only counted (`docs/STATUS.md`: "All 21 forensic modules: NOT STARTED"); no enumeration was found in the repository's Markdown files, so the release gate cannot be evaluated against them. (3) Whether an image-builder tool (`mke2fs`, `debugfs`) counts as a "tool" under Rule 3 is not stated by the original text. The Rule 3 task explicitly decided that a version change of a fixture-building tool invalidates the evidence of the capabilities whose fixtures it builds, so both are tracked (role `fixture_builder`); the original wording itself is unchanged.
Decision not made by this phase: which independent implementation could serve as parity reference for each tool.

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

## Tool-version probe (Rule 3, installed tools; build/release boundary only)
**Command.** `python3 -I scripts/capability_registry.py check --probe-tools` (usually with `--strict`). It first runs the normal consistency check, then probes the tools installed on THIS machine with the same `observe_tools()` that recorded the baseline (`scripts/run_capability_tests.py`) and compares them with `evidence.json.environment.observed_tool_versions`, for exactly the tools each capability lists in `observed_tools`. `generate`, the API loader, the worker and the sandbox never probe tools (tested); `--probe-tools` with `generate` is refused.

**Dependency matrix** (grounded by `tests/integration/test_capability_tool_trace.py`, which runs every mapped test with `subprocess.Popen` observed and requires the executables really started to equal the declared ones; a tool the map omitted, as `debugfs` was before this change, fails it):
| tool | role | why it is required (repository use) | capabilities that depend on it | a version change affects |
|---|---|---|---|---|
| `exiftool` | analyzer | `ExifToolAdapter` runs it (through the isolated runner) | `metadata.exiftool.extract` | that capability only |
| `qpdf` | analyzer | `QpdfAdapter` runs it | `structure.qpdf.json` | that capability only |
| `fls` | analyzer | `SleuthKitFlsAdapter` runs it on ext images and on the bounded partition view | `disk.sleuthkit.fls_listing`, `disk.sleuthkit_fls_partition.listing` | those two |
| `mmls` | analyzer | `SleuthKitMmlsAdapter` runs it; the partition capability runs it to find the partition it maps | `disk.sleuthkit_mmls.mbr_table`, `disk.sleuthkit_fls_partition.listing` | those two |
| `mke2fs` | fixture builder | `tests/support_files.py` builds the ext2/3/4 images every disk test analyses; its version shapes the fixture bytes | the three disk capabilities | `fls_listing`, `fls_partition.listing`, `mmls.mbr_table` |
| `debugfs` | fixture builder | `tests/support_files.py` populates the images, `tests/support_fls_fixtures.py` reads block lists and edits inode times | the three disk capabilities | the same three |
Not mapped: `exiftool` and `qpdf` capabilities do not run any e2fsprogs tool; the mmls capability does not run `fls`, the listing capability does not run `mmls` (all asserted by the trace test). `perl` (interpreter of the exiftool script), `unshare` (isolation wrapper) and `/bin/true` (the runner's self-check) are started by the tests but NOT version-tracked (listed in the trace test as untracked, with the reason).

**Behaviour per capability and tool** (a capability is AFFECTED if any of its tools is not `ok`; tools it does not list are `not_applicable` to it and never affect it):
| state | meaning |
|---|---|
| `ok` | installed version equals the recorded one |
| `version_mismatch` | both known, different: the evidence must be rerun |
| `missing_executable` | the tool was not found on this machine |
| `probe_failed` | the probe raised, timed out, or reported nothing for the tool |
| `unparseable_version` | the tool answered but no version could be parsed |
| `baseline_missing` | the evidence recorded no entry for the tool (it predates the mapping) |
| `baseline_undetected` | the evidence run itself could not detect the version, so there is nothing to compare with |
Unknown is never treated as unchanged. Output names each affected capability, the tool, its role, the state and the recorded/installed versions; exit code 1 and a hint. The probe is read-only: it never rewrites `evidence.json`, `registry.json` or `provenance.json`.

**Clearing a mismatch.** Only evidence recorded again with the new versions clears it: rerun `scripts/run_capability_tests.py --require-clean` on a clean tree (it reruns the mapped tests and rewrites `evidence.json` with the newly observed versions), then `generate`. Regenerating the registry alone does not clear it (tested), because the probe compares the installed tools with `evidence.json`, which `generate` only reads.

**Enforcement boundary and remaining gaps (Rule 3 is NOT fully implemented).**
- It is a build/release check that someone must run (`--probe-tools`); nothing runs it automatically, and a plain `check` or `generate` does not probe. The environment that runs it must be the one whose tools matter (typically the release/evidence machine).
- The registry's `status` stays `tested` after a tool change until the evidence is regenerated; the API and reports do not learn about an installed-tool change at runtime. Run-level labels (`label_run`) compare the version a RUN used with the evidence's observed version, as before.
- Evidence is unsigned: editing `evidence.json`'s `environment` by hand would satisfy the probe without rerunning the tests. The probe cannot distinguish a rerun from a hand edit; only the normal stale-digest check (code, fixtures, tests) and review protect against that.
- Versions are compared as exact strings; a patch-level change counts as a mismatch (deliberately conservative). Tool builds with the same version string but different behaviour (distribution patches) are not detected.
- Tools not started by the mapped tests, the isolation wrapper, interpreters and shared libraries are not tracked. The sandbox rootfs digest is not covered (see below).

## Provenance and release flow (audit finding F4)
- `scripts/run_capability_tests.py` records `source_commit`, `tree_clean_at_start` and `dirty_paths` (untracked files count) in `provenance.json`; `--require-clean` refuses to run (exit 3) on a dirty tree. If git is unavailable the state is recorded as unknown (`null`), which `--require-clean` refuses and `check --strict` flags.
- `evidence.json.environment.observed_tool_versions` holds versions DETECTED by running the tools (exiftool, qpdf, fls, mmls, mke2fs, debugfs): `{"version": "..."}`, or `{"version": null, "reason": "..."}` when the tool is missing or its version cannot be read. Nothing is filled in by hand. The versions the fixtures were recorded with are the separate, human-declared `fixtures.json` values (`fixture_tool_versions` in the registry); `observed_tool_versions` and `observed_tools_undetected` are the detected ones.
- `check` verifies consistency of the files with the current tree. It prints that the files are unsigned: a passing check proves nothing was edited out of step, NOT that the recorded tests ran. `check --strict` makes provenance problems fatal (a dirty run, no commit, an undetected tool, no observed versions).
- Release flow: (1) commit code, tests and docs so the tree is clean; (2) `python3 -I scripts/run_capability_tests.py --require-clean`, then `python3 -I scripts/capability_registry.py generate`; (3) commit only the `capabilities/` outputs; (4) `check --strict` and the full regression on that final commit. Because the outputs are committed afterwards, `source_commit` names the code commit and only `capabilities/` differs between it and the final HEAD.
- Run-time labels (`label_run`) compare a run's tool version with the OBSERVED versions of the evidence run.

## Commands
```
python3 -I scripts/run_capability_tests.py --require-clean   # runs the mapped tests, rewrites evidence.json and provenance.json
python3 -I scripts/capability_registry.py generate
python3 -I scripts/capability_registry.py check [--strict] [--probe-tools]   # exit 1 on any inconsistency, stale evidence or (with --probe-tools) installed-tool version mismatch
```

## Not implemented / limits
- No parity test and no independent ground-truth fixture exist; therefore no capability can exceed `tested`.
- Recorded fixtures are tool output (expected ExifTool 13.59, qpdf 11.9.0, The Sleuth Kit 4.14.0) over builder-made files and images; they are not independent ground truth.
- Tests run on the host with the real tools; sandboxed (runc) execution evidence, rootfs digest and per-tool-version matrices are not part of the registry.
- No attestation/signature of the registry or evidence (unsigned; integrity is by sha256 consistency only, which detects accidental or partial edits, not a deliberate rewrite of all files, and does not prove that the tests ran).
- Dependency tracking is partial by construction (see the manifest section). Run-time loading verifies the descriptor digest only; dependency digests are verified by `check`.
- Test scope of Phase 19.1: the unit, integration, API and report tests for the registry ran on SQLite-backed fixtures where a database is involved; they are NOT PostgreSQL evidence. PostgreSQL coverage is claimed only for the groups run with `ARGUS_REQUIRE_POSTGRES=1` as recorded in the phase report.
- The long-term target (21 forensic modules, the original release gate on missing or `unverified` entries, UI support pages, report limitation text generated from the registry, the runtime form of the Rule 3 reset) is not implemented; see the requirement table and the Tool-version probe section above.
