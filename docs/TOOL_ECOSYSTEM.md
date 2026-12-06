# Tool ecosystem: evaluation and integration (Phase 25)

ARGUS needs more analysis depth. This document records what was examined, what was integrated, what was refused and why. It is a
factual record: "integrated" means the code, tests and CI job named below exist. Licences were read from each project's LICENSE file
(sparse clone of the default branch, 2026-12-04). The full licence record is in [LICENSE_MATRIX.md](LICENSE_MATRIX.md).

**Rules that applied to every candidate.** These all come from the README and ENGINE.md.

- An integration goes through the existing contracts. Evidence is read through the analysis gate, with integrity verification and case scope.
- Every tool is a registered `ToolSpec`: deny-by-default policy, schema-validated input and output, availability probe, timeout.
- Tools are called by a specialist agent that holds the matching capability. Its tasks are planned by the investigation planner and run by the task runtime.
- Results come back as observations, findings with an evidence basis, timeline events and correlations. They feed the same report and the same hash-chained audit.
- No tool runs beside the engine.
- Nothing is faked when a tool is missing. The tool reports `unavailable` or `missing_dependency`, and the result says what was not done.
- No code under a noncommercial or strong-copyleft licence enters the proprietary product.
- Running a program as a subprocess, or calling it over an API, is **not** assumed to remove licence obligations.

## Summary

| Project | Licence (read) | Maintenance (last commit / highest tag seen) | Decision | Integration method |
|---|---|---|---|---|
| mandiant/capa | Apache-2.0; rules and FLIRT signatures Apache-2.0 | 2026-12-02 / v10.0.0 | **Integrated** (`capa.analyze`) | Separate program in its own virtualenv; bounded subprocess adapter |
| mandiant/flare-floss | Apache-2.0 | 2026-12-04 / v3.2.0 stable (v4 in alpha) | **Integrated** (`floss.strings`) | Same |
| google/timesketch | Apache-2.0 | 2026-11-26 / 20261014 | **Interoperability** | ARGUS writes Timesketch JSONL (`format=timesketch`); no Timesketch code |
| volatilityfoundation/volatility3 | Volatility Software License 1.0 | 2026-12-03 / v2.28.2 | Already integrated earlier (`volatility.banners`), operator-installed | Subprocess adapter; not redistributed pending legal review of the VSL |
| log2timeline/plaso | Apache-2.0 (libyal deps LGPL-3.0) | 2026-11-25 / 20261027 | Candidate, next batch | Optional specialist service (heavy dependency tree) |
| EricZimmerman/MFTECmd | MIT | 2026-12-01 / 2026.10.1 | Deferred | Needs .NET; an ARGUS-authored $MFT parser is preferred, MFTECmd as test oracle |
| NationalSecurityAgency/ghidra | Apache-2.0 (+ bundled third-party components) | 2026-12-04 / 12.2 | Deferred | Possible optional headless service; JDK, ~1 GB; capa covers the main need |
| Yamato-Security/hayabusa | **AGPL-3.0** | 2026-12-04 / v4.5.1 | Refused for bundling | Its idea is implemented natively: **ARGUS Sigma evaluator** (`windows.sigma`, below) |
| Velocidex/velociraptor | **AGPL-3.0** | 2026-12-04 / v0.77.4 | Refused for bundling | Possible later: connector to a customer-run server, after legal review |
| fox-it/dissect | **AGPL-3.0** | 2026-11-01 / 3.22 | Refused for bundling | Design reference (target-agnostic loaders) |
| AtlasFO/Atlas-Community | **PolyForm Noncommercial / Free Trial** | 2026-11-03 / v1.0.3 | **Refused** | Architecture reference only, unless a commercial licence is obtained |
| langchain-ai/langgraph | MIT | 2026-12-03 / per-package tags | Ideas only | Not a dependency |
| crewAIInc/crewAI | MIT | 2026-12-04 / v1.10 | Ideas only | Not a dependency |
| openai/openai-agents-python | MIT | 2026-12-04 / v1 prereleases | Ideas only | Not a dependency |

GitHub security advisories were **not** queried for these projects: the API scope of this environment does not cover them. Check them
before each pinned upgrade.

## What was integrated

### capa: capability identification (ATT&CK / MBC)

- **What it adds.** ARGUS's own parser reports headers, sections, imports and entropy. capa disassembles the code (vivisect) and matches
  1,054 community rules, which report *behaviour*: "act as TCP client", "inject into process", "check for debugger". Each rule maps to
  MITRE ATT&CK and the Malware Behavior Catalog. Building this in-house would mean rewriting a disassembler and a rule engine. The
  Apache-2.0 licence makes reuse clean, so the internal option has no advantage.
- **How it runs.**
  - `engine/flare.py` registers `capa.analyze`.
  - It reads the evidence through `_read_for_parse_as`, which checks scope and integrity, then writes a private 0700 copy.
  - It runs the operator-installed `capa -j -q -r RULES -s SIGS -- copy` through `run_bounded`: no shell, scrubbed env with a private
    `HOME`, rlimits of 4 GB and 400 s CPU, a timeout, and a private network namespace where `unshare --net` works.
  - The capa JSON is reduced to a bounded summary: name, namespace, ATT&CK and MBC ids, match count, first addresses. Library rules are dropped.
  - Every result records the capa version and the tree hashes of the rule set and of the signatures.
- **Into the result.** The malware specialist (`malware.static.analyze`) records one observation that lists all capabilities.
  - Only namespaces in a fixed table become findings, each with a hedged severity and confidence: malware-family, process injection,
    persistence and impact. Anti-analysis, collection, load-code and C2 communication were dropped from the table after they fired on 9 of 24
    real benign binaries (docs/VALIDATION.md). They remain listed as capabilities.
  - Each finding cites the evidence and the match addresses, and states that a capability is not proof of use.
  - Plain networking or file I/O stays an observation.
- **Pinning.**
  - `scripts/install_flare_tools.sh` installs `flare-capa==10.0.0` in its own virtualenv.
  - It fetches capa-rules at commit `805f9eac` (v10.0.0) and the signatures at capa commit `85813ebc`.
  - It refuses to finish unless both tree hashes match the pinned values.

### FLOSS: strings, including obfuscated ones

- **What it adds.** Static strings (ASCII/UTF-16, Go and Rust aware), and network indicators found in them (IPv4, URLs, host names).
  Nothing is resolved or contacted.
- **Policy decision: emulation is off by default.** FLOSS recovers stack, tight and decoded strings by *emulating* the sample's
  functions with vivisect's CPU emulator. That is interpretation in Python: no native instruction of the sample runs and no system call
  reaches the host. It is still more than reading bytes, so it runs only when the deployment sets `ARGUS_FLOSS_EMULATION=1`. Every
  result records `mode: static` or `static+emulation`, and the "NOT done" warning names emulation when it did not run.
- **Into the result.**
  - One observation gives the counts.
  - Recovered strings are a separate observation, plus a low-severity finding: "Obfuscated strings: N recovered".
  - Embedded indicators are an observation that a new correlation rule consumes (below).

### New correlation: executable ↔ network capture

`binary_address_in_capture` and `binary_host_in_dns` (engine/correlate.py):

- **What they detect.** An IPv4 address embedded in an executable is a peer in a captured flow from *other* evidence, or a host name
  embedded in an executable was looked up in a captured DNS query.
- **How they are reported.** They are deterministic and list their members. Each states what it does **not** establish: which process
  sent the traffic, and whether the program uses the string.

### Timesketch export

`GET /v1/engine/requests/{id}/report?format=timesketch` returns the report's placed timeline as JSONL.

- **Fields.** Each line carries the fields Timesketch's importer requires (`message`, `datetime`, `timestamp_desc`, `timestamp`) plus
  ARGUS provenance: evidence ids, locator, source timestamp, zone basis, precision and the report SHA-256.
- **Omitted events.** Unplaced events are left out, because Timesketch needs a time and ARGUS never assumes one.
- **Where to find it.** The console shows a **Timesketch** download next to PDF/HTML/JSON.

### Console

- **Investigation → Executable behaviour.** This tab appears when capa or FLOSS ran. It shows the capa table with ATT&CK and MBC
  links, FLOSS counts and mode, recovered strings, and embedded indicators as plain text (never as links).
- **Tools → Engine tools.** This tab shows each tool's execution mode and third-party licence.

## Tests (what runs where)

| Test | Kind | Where it runs |
|---|---|---|
| `Summaries.*`, `Correlation.*`, `States.*` (tests/integration/test_engine_flare.py) | FIXTURE: recorded, sanitised real capa 10.0.0 / FLOSS 3.2.0 output over the synthetic sample; pure correlation; probe states | everywhere |
| `Engine.test_unconfigured_tools_are_reported_not_faked` | REAL engine, tools pointed nowhere | everywhere |
| `Engine.test_timesketch_export_*` | REAL engine + API | everywhere |
| `Engine.test_real_capa_and_static_floss_over_the_synthetic_executable` | REAL capa + FLOSS over a gcc-built sample whose behaviour is known from its source | CI job *Malware tools* (gating; a skip fails the job), and locally where installed |
| `Engine.test_real_floss_emulation_recovers_the_encoded_marker_when_policy_allows` | REAL FLOSS emulation: a XOR-encoded marker that is provably absent from the file's bytes is recovered exactly | same |
| `Engine.test_real_embedded_address_correlates_with_a_capture_from_other_evidence` | REAL FLOSS + engine correlation with a synthetic PCAP | same |

The synthetic sample (`tests/fixtures/flare/fixture_src.py`) is compiled at test time and never executed. Its socket code is guarded
by `argc > 99`, so it would not connect even if someone ran it.

Also verified by hand, not as an automated test:

- the production-mode Docker stack built with the tools (image `Dockerfile.argus`, stage `flare`);
- an investigation through the console's BFF over the same sample plus a PCAP, which produced 8 capa capabilities, FLOSS static
  strings and the `binary_address_in_capture` correlation.

Inside the container, `network_namespace` is reported `false`, because unprivileged `unshare --net` is not permitted there. The
container's own isolation applies instead: read-only root, no capabilities, non-root user.

### Sigma over EVTX (`windows.sigma`): ARGUS-authored, replaces the need for Hayabusa

- **What it is.** An in-process, deterministic evaluator of the public Sigma specification over events from ARGUS's own EVTX parser.
  - **Supported:** `windows` log sources (services and categories mapped to channels and event ids; `process_creation` also from Security
    4688, with field names mapped); maps, lists and keywords; wildcards; the modifiers `contains`, `startswith`, `endswith`, `all`, `re`,
    `cidr`, `windash`, `lt/lte/gt/gte` and `exists`; `and/or/not`, parentheses, `1 of` and `all of`.
  - **Refused with a reason, never approximated:** aggregations, `near`, `timeframe`, correlation rules, and the
    `base64`/`utf16`/`fieldref` modifiers.
- **Rules.**
  - The ARGUS baseline: 8 rules in `deploy/sigma/argus`, our own text, each with ATT&CK tags.
  - Optionally, an operator directory (`ARGUS_SIGMA_RULES`), for example a SigmaHQ checkout under DRL-1.1, which is not bundled.
  - The tree hash of every source is recorded.
- **Measured here.** Against SigmaHQ `rules/windows` (commit `96881343`), 2,343 of 2,435 rules compile, and the 92 refused rules carry
  their reasons. One evaluation pass over 5,001 synthetic events took about 17 s.
- **Into the result.**
  - Each matching rule becomes one finding: the rule's level becomes the severity, its status the confidence (0.5–0.7), and its
    false-positive notes are quoted. The basis is the matched EVTX records.
  - A `sigma.match` timeline event is added.
  - A summary observation records the counts and sources.
  - The console shows the matches on the **Detections & behaviour** tab.
- **Tests.**
  - `tests/integration/test_engine_sigma.py`, 10 tests: semantics, refusals, and the baseline matching exactly the constructed records
    while the machine-account ticket is filtered.
  - An operator rule directory with one usable rule, one unsupported rule and one non-Windows rule.
  - The Phase 23 EVTX fixture gains no Sigma finding.
  - These tests are part of the gating CI job.

## Ideas adopted from the agent frameworks (no dependency)

The ARGUS engine stays authoritative: the planner, policy, task runtime, audit and recovery. LangGraph, CrewAI and the OpenAI Agents SDK
were read for ideas only:

- **Already present in ARGUS.** Durable, resumable tasks with recorded state (LangGraph checkpointing), typed contracts and structured,
  validated outputs (Agents SDK structured output), and specialist "roles" with declared capabilities (CrewAI roles).
- **Planned.**
  - Tracing spans per task and tool call, exportable to OpenTelemetry.
  - An evaluation harness that scores specialists against labelled synthetic cases.
  - Input and output guardrails for a future, optional, off-by-default AI assistant. That assistant may only *submit* investigation
    requests through the same authorised API. It cannot create or alter findings, cannot widen scope, and is audited like a user.

## Next candidates (in order of value)

1. **Sigma:** done (above). Next: more log-source mappings, more ARGUS-authored rules, and a legal decision on shipping SigmaHQ rules (DRL-1.1).
2. **Plaso** as an optional specialist service for disk-image super-timelines. Its output enters as evidence-linked timeline events.
3. **$MFT parsing**, in-process and bounded: done for extracted `$MFT` files (`engine/parsers/mft.py`); MFTECmd as a ground-truth oracle in tests where .NET is available is still pending.
4. **Ghidra headless** as an optional decompilation service for analysts. It is not used for automatic findings.
