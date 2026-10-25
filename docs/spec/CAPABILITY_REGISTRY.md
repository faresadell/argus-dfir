# Capability Registry and Analyzer Contract v1 (Phase 19)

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
| `evidence_map.json` | per capability: adapter, `declared_ceiling`, mapped tests with class and origin, limitations | humans (reviewed) |
| `fixtures.json` | fixture manifest: origin, tool version, `independent` | humans (reviewed) |
| `evidence.json` | canonical projection: outcome per mapped test + component digests. No timestamps, durations, git state or platform | `scripts/run_capability_tests.py` |
| `provenance.json` | volatile facts of the evidence run (time, durations, git head, platform, failure text). Not covered by any digest | `scripts/run_capability_tests.py` |
| `registry.json` | derived status per capability | `scripts/capability_registry.py generate` |
| `registry.sha256` | sha256 of registry.json | same |

Generation is deterministic: the same inputs give byte-identical `evidence.json`/`registry.json` (tested). Changing `provenance.json` alone changes nothing.

## Test classes
`ground_truth` (expected values from the builder's inputs or an independent computation; origin `recorded`, i.e. tool output, is **rejected** as ground truth),
`regression` (compared with recorded output or the golden baseline; never above `tested`), `hostile`, `internal_consistency`, `execution`, `parity`
(independent implementation), `limitation` (documents a limit that is NOT detected). Test bodies were read before classification. Origins: `builder`, `independent`, `recorded`, `synthetic`.
Synthetic fixtures are not independent evidence.

## Status lattice
`unverified < tested < partial < supported`, plus `failed` and `unsupported`.
1. Evidence can only lower or hold a status; the declared ceiling can only lower it; stale, missing, skipped or unmapped evidence never raises it.
2. `tested`: the adapter's golden regression test passed (and no mapped test failed or is stale).
3. `partial`: `tested` + a passing non-synthetic `ground_truth` test + a passing `hostile` test + no mapped test left unrun.
4. `supported`: `partial` + a passing ground-truth test over an **independent** fixture + a passing `parity` test + no `limitation` test + an `attestation` in the evidence map. Never assigned otherwise.
5. Every capability ships with `declared_ceiling = "tested"`. **Raising a ceiling needs explicit approval after the evidence and classification are shown.** `registry.json` records `derived_status` next to `status` so the gap is visible.
6. Reasons are listed per capability (`ceiling_applied`, `no_parity_test`, `no_independent_fixture`, `no_nonsynthetic_ground_truth`, `tests_not_run`, `stale_evidence`, `test_failed`, `runtime_mismatch`).

## Binding evidence to code (components)
Each capability records six digests the evidence was produced against: `adapter_code` (source files of the adapter and its non-stdlib bases), `descriptor`,
`normalizer_code` (source of its normalizer classes), `golden` (parser+normalizer output over the recorded fixtures), `fixtures` (bytes of the fixtures its tests use),
`test_code` (mapped test files and `tests/support*.py`). If any differs from the current tree, only that capability is `unverified` with `stale_components`. Works on a clean checkout without `.git`.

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

## Commands
```
python3 -I scripts/run_capability_tests.py        # runs the mapped tests, rewrites evidence.json and provenance.json
python3 -I scripts/capability_registry.py generate
python3 -I scripts/capability_registry.py check   # exit 1 on any inconsistency or stale evidence
```

## Not implemented / limits
- No parity test and no independent ground-truth fixture exist; therefore no capability can exceed `tested`.
- Recorded fixtures are tool output (ExifTool 13.59, qpdf 11.9.0, The Sleuth Kit 4.14.0) over builder-made files and images; they are not independent ground truth.
- Tests run on the host with the real tools; sandboxed (runc) execution evidence, rootfs digest and per-tool-version matrices are not part of the registry.
- No attestation/signature of the registry (unsigned; integrity is by sha256 consistency only, which detects accidental or partial edits, not a deliberate rewrite of all three files).
- The long-term target (21 forensic modules, release gate on `unverified` entries, UI support pages) is not implemented.
