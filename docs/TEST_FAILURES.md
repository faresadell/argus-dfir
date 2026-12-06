# Test failure review (2026-12-04)

Every failing test from a full local run, with its root cause and the remediation path. **No test was skipped, disabled or loosened to get
green.** A test that needs a tool this host does not have stays red here until it runs where the tool is present.

Host: development container, Ubuntu 24.04, Python 3.13, kernel 6.18 (Landlock ABI 7), running as root. Not installed: The Sleuth Kit (fls, mmls),
exiftool, qpdf. Installed for verification: capa 10.0.0, FLOSS 3.2.0, yara, tshark.

## Runs

| Suite | Command | Result |
|---|---|---|
| isolation | `python3 -I -m unittest discover -s tests/isolation -p "test_run_bounded*.py"` | 15 / 15 OK |
| capa/FLOSS (real tools) | `python3 -I -m unittest discover -s tests/integration -p test_engine_flare.py` | 31 OK, 0 skipped |
| engine service | `... -p test_engine_service.py` | 13 OK, 2 skipped (tools absent) |
| integration (all) | `python3 -I -m unittest discover -s tests/integration` | 443 run: 10 failures, 14 errors, 94 skipped |
| API | `python3 -I -m unittest discover -s tests/api` | 117 run: 2 failures, 1 error, 25 skipped |
| web e2e | `scripts/e2e_web.sh` (real API, runner, production build, Chromium) | 30 / 30 passed |
| unit, tool probe | `tests/unit/test_tool_version_probe.py` | 25 / 26: the real-environment check fails (tools absent) |

## Failures and remediation

| # | Tests | Root cause | Category | Remediation |
|---|---|---|---|---|
| 1 | `test_engine_documents` ×2, `test_engine_forensics` ×3, `test_engine_investigate` ×2, `test_engine_linux` ×2, `test_engine_malware` ×1: `KeyError: 'e0.pdf'` | The planner adds a PDF branch only when qpdf is usable. These tests indexed it unconditionally. | test bug | **Resolved.** One shared assertion (`assert_pdf_branch_skipped`) checks the PDF branch in each environment. With qpdf, the branch must be planned and skipped by its condition. Without qpdf, it must be absent, and the plan must list `pdf.triage` as unplanned. This is the rule the TSK branches already follow. The tests that need the real qpdf output stay gated on qpdf. Unmasked one stale assertion (see the table below). |
| 2 | `test_capability_dependency_trace` ×6 (exiftool, fls, fls_partition, mmls, qpdf, untracked dependency) | The trace runs the real-tool tests to record the files each tool touches. Those tests skip without the tools, so the trace correctly refuses to call an incomplete trace a pass. | environment | **Resolved where the pinned tools exist.** With TSK 4.14.0, qpdf 11.9.0 and ExifTool 13.59 from `scripts/build_forensic_tools.sh`, both trace files pass: 12 / 12 locally. Still red on a host without the tools, by design. |
| 3 | `test_capability_tool_trace` setUpClass | Same as 2 (`test_sleuthkit_real` skipped). | environment | **Resolved** as 2. |
| 4 | `test_engine_graph` ×3 (cancellation, failure, timeout) | The shared helper `stale_worker_report` asserted qpdf `available`, although no PDF adapter is involved in graph tasks. | test bug | **Resolved.** The helper takes the adapter its caller needs. Graph tests need none, and they keep asserting their own precondition (graph computation `available`). Worker tests still require qpdf. 13 OK here. |
| 5 | `test_engine_service.test_discovery` | **Stale test.** It expected `unavailable` for a missing qpdf. Since the finer statuses were added the service reports `missing_dependency`, as the test's own exiftool line already expects. | test bug | **Fixed** in this batch: the expectation now matches the documented status. The status is unchanged and stays the more specific one. |
| 6 | `test_api_workflow`, `test_api_postgres_split_roles`: `test_health_ready_tools_and_openapi_need_no_secrets` | Both assert exiftool is reported `available` by the worker. exiftool is absent here. | environment | **Resolved** with the pinned ExifTool 13.59: `test_api_workflow` 6 / 6, `test_api_postgres_split_roles` 16 / 16. |
| 7 | `test_cli_engine.InstalledClient` setUpClass | `pip install` of `argus-client` with Debian's system setuptools fails (`AttributeError: install_layout`). This is a Debian-patched setuptools issue, not ARGUS code. | environment | Run in a virtualenv with upstream setuptools (CI does). Not reproduced in CI. |
| 8 | `test_release_attestation` ×2, `test_tool_drift_closure` (unit) | These tests run the gate machinery (on temporary copies, with a test key) against the **live** tool observation, which needs fls, mmls, exiftool and qpdf at the pinned versions. Ubuntu 24.04 apt has TSK 4.12.1 and exiftool 12.76, so apt alone cannot satisfy them. | environment | **Resolved where the pinned tools exist**: 38 / 38 and 22 / 22 locally with the pinned builds. Correction to the earlier entry: these tests compare tool **versions**, not the lock machine's binary hashes. The real gate (`release_gate.py verify` on this repository) still refuses, as it must: there is no owner attestation for this commit. **Nothing about the gate was changed.** |
| 9 | `test_tool_version_probe.test_the_real_environment_detects_every_tracked_tool` | Checks the real host; tools absent. | environment | **Resolved** with the pinned builds (26 / 26). The other 25 tests in the file were made hermetic earlier. |
| 10 | `test_engine_malware` yara test | It was hidden behind the `KeyError` of item 1. | — | **Resolved** with item 1: it now runs here against real yara and passes. |

## Unmasked once item 1 was resolved

| Test | Cause | Fix |
|---|---|---|
| `test_hand_built_pe_ground_truth_and_no_execution` | It expected the old warning "NOT done: execution". Commit `86d1960` correctly reworded the warning to "NOT done: native execution, …, emulation" when FLOSS emulation became opt-in. The test never reached that line here. | The assertion now requires exactly one such statement and that it names emulation, which is off by default. That is stricter than before. |

## Found and fixed in CI (not environment)

| Test | Cause | Fix |
|---|---|---|
| `tests/isolation` ×3 on GitHub runners (`PermissionError` executing `/opt/hostedtoolcache/.../python3.13`) | Landlock **correctly** denied the probe interpreter: on runners Python lives outside the system read paths. The confinement worked. The test forgot to grant the probe the read access a real tool gets for its own tree (`flare._tool_root`). | The test now grants the interpreter's prefix (`sys.base_prefix`) read-only. The confinement policy is unchanged. |
| `test_engine_flare.FailureHandling` ×6 on GitHub runners (`PermissionError`) | The same cause in the **product**: the mock tools' shebang names the runner's Python, outside the granted paths. A real capa/FLOSS virtualenv built on such a Python (pyenv, `/opt`) would fail the same way. | `flare._tool_read_roots` also grants the interpreter's own prefix (from the shebang or the virtualenv's `python`) read-only. It refuses `/` and one-level prefixes. Proved with a control in `tests/isolation` (`ToolInterpreterOutsideSystemPaths`). |
| `test_engine_flare` input-modification test on GitHub runners | With Landlock turned off for this test, the non-root runner's 0400 mode stopped the write before the hash check could act. Locally, root ignores the mode. | The mock tool now does what a hostile tool running as the file's owner can do: `chmod` the copy, then write it. The hash check catches it on any uid. Verified as root and as `nobody`. |

## Second pass: TSK, qpdf and exiftool installed locally (apt), Volatility test-only checkout

Installing the tools (Ubuntu 24.04 apt: TSK 4.12.1, qpdf 11.9.0, exiftool 12.76, which are **not** the release pins) let tests run that had
been skipped. They exposed these defects, now fixed:

| Defect | Found by | Fix and regression test |
|---|---|---|
| A tool installed as `/bin/<tool>` got `/` as its Landlock read root, so the whole filesystem was readable. | review while extending confinement | Roots of `/` or one level are never granted. `ReadRootsNeverWiden` (tests/isolation) |
| fls/icat (deleted-file recovery) and Volatility ran without the private run directory or Landlock. | planned gap (`ISOLATION.md`) | Both now run on a 0400 copy, confined. The record is asserted in `test_engine_deleted` and in the real-Volatility test. |
| Confined Volatility failed: Python's `urllib` reads `/etc/mime.types`. | real Volatility 3 under Landlock | `/etc/mime.types` added to the system read paths (non-sensitive). |
| UDP was not restricted where `unshare --net` is refused (Landlock covers TCP only). | ISOLATION.md "not covered" | A seccomp socket filter denies IPv4/IPv6/packet sockets, io_uring and non-native ABIs. Proved by a real UDP listener plus a control (`Udp`, 3 tests). |
| Case activity page looked empty after a second investigation: engine steps were hidden on the **client** from a fetched page of 100. | new e2e detections step | Filter moved into the query (`engine_steps=hide`). API regression test with 150 engine entries and keyset paging. |
| The e2e harness left its engine runner running after cleanup: `$!` was a subshell, because the runner was started through a shell function. | an orphan `engine-serve` found in the process list | The interpreter is now started directly, and cleanup reports any survivor. Verified: no process left after the 33-step run. |
| The detections tab showed nothing for an executable when capa/FLOSS were absent, so "not run" looked like "nothing found". | new e2e detections step | The tab lists the tools that did not run, with the recorded reason. Covered by the e2e step in both branches (tool present or absent). |

**Known limit (by design, not a defect), revised 2026-12-05.** The planner adds one task per specialist per evidence item. With the cloud-log
specialist (L5) a plan needs 22 tasks per item, or 23 with Volatility configured. The request cap was 64, which would have refused a 3-item
investigation in every configuration, although the product promises up to 3 items (`MAX_EVIDENCE`). The cap is now **72**: 3 items fit in
every configuration (23 × 3 = 69). Execution limits are unchanged: at most 16 tasks run at once per runner, per-agent concurrency still applies,
and conditional tasks whose condition is not met are skipped without running. The planner still refuses a plan over the cap explicitly, with
the computed bound, and never truncates it.

**Revised 2026-12-06 (L5b).** The email and network-log specialists add one task each per item: 24 tasks, or 25 with Volatility configured.
The cap is now **78** (25 × 3 = 75), for the same reason and with the same unchanged execution limits. The planner test for the 3-item
promise still runs against the cap.

## Pinned tools from verified sources (2026-12-04)

`scripts/build_forensic_tools.sh` now builds TSK 4.14.0, qpdf 11.9.0 and ExifTool 13.59 as well as YARA. Each source is checked before use
(tarball sha256, or git commit plus the `exiftool` script digest from the lock). With those builds on `PATH`, locally:

| Suite | Result |
|---|---|
| `test_sleuthkit_real`, `test_mmls_real`, `test_partition_real`, `test_fls_states_real`, `test_qpdf_real`, `test_exiftool_adapter` | 10, 13, 14, 14, 5, 9: all OK, no skip |
| `test_engine_documents`, `test_engine_forensics`, `test_engine_deleted` | 13 (1 skip), 32 (2 skips), 4: OK. The skips are the recorded-mmls fixture variants, which hand over to the real-TSK test when fls is installed |
| `tests/isolation/test_worker_*` | 129 OK |
| `tests/graph/test_graph_*real*` | 4 OK |
| capability traces (items 2, 3) | 12 OK |
| `test_tool_version_probe`, `test_tool_drift_closure`, `test_release_attestation` (items 8, 9) | 26, 22, 38 OK |
| `test_api_workflow`, `test_api_postgres_split_roles` (item 6) | 6, 16 OK |

CI: the job `forensic-tools` builds the tools and runs the first three rows, failing on any skip except the one fixture hand-over, matched
by its exact text. The job `image` builds the production image and runs the isolation probe inside it. The forensic tools were briefly part
of that image and were removed: in the compose stack they run only through the analyzer worker, which the stack does not include.

## Found when GitHub's `ubuntu-latest` moved to Ubuntu 26.04 (gcc 15, e2fsprogs 1.47.2, systemd 259)

| Defect | Found by | Fix and regression test |
|---|---|---|
| **Product bug: the engine's ext superblock parser reported encryption as casefolding and vice versa.** Incompat bits 0x10000 and 0x20000 were swapped. Bit 0x2000 and RO-compat 0x10 also had names dumpe2fs does not print (`csum_seed`, `gdt_csum` instead of `metadata_csum_seed`, `uninit_bg`). | `test_superblock_matches_dumpe2fs` failed on the full suite: mke2fs 1.47.2 enables `metadata_csum_seed` by default. Reproduced in an `ubuntu:26.04` container. The swap was found by reviewing the table against the kernel's bit values. | `engine/parsers/extfs.py` uses the kernel bits and e2fsprogs' print names. New test `test_every_feature_name_and_bit_matches_dumpe2fs`: four real images with features set explicitly (it does not depend on mke2fs defaults), each compared with dumpe2fs. It failed 4 / 4 before the fix and passes now. `analysis/sleuthkit.py` has the right bits but also says `csum_seed`. It is digested by the Capability Registry, so renaming it would invalidate the recorded fls evidence. It is left for the next attested release (a name in a quality note, not a wrong bit). |
| TSK 4.14.0 did not compile: `crc.h` declares `typedef unsigned bool`, an error in C23, gcc 15's default. | the new `forensic-tools` job | The build pins `-std=gnu17`, the dialect the code was written for. Verified with gcc 15.3 (`gcc:15` image) and gcc 13. |
| The full suite's output did not show tracebacks. `scripts/run_tests.sh` printed the first 80 lines of a failing directory, so the cause of a CI failure was invisible. | the two failures above | Every FAIL/ERROR block is printed, from the first `=====` line to `Ran N tests`, capped at 400 lines per directory. Checked with a deliberate failure. |
| `SystemdAnalyze.test_verify_reports_nothing` fails on the runner. | full suite on Ubuntu 26.04 | **Fixed (test/environment).** The traceback showed the warning came from a host unit (`xfs_scrub_all.service`, `CPUAccounting`), not ours: `systemd-analyze verify` also reports problems in units it loads from the host. The test ignores lines that name a unit file under `/usr/lib`, `/lib`, `/etc` or `/run` systemd directories; any other output, or a non-zero exit, still fails it. Our unit is clean in an `ubuntu:26.04` container with systemd 259. |
| The recorded TSK fixture images did not rebuild byte for byte on the runner: 18 of 19 SHA-256s differed. | `test_image_builder_is_reproducible_and_matches_the_recorded_hashes`, the first time it ran on 26.04 | **Fixed (test).** Proven in containers: the same builder gives 0 / 19 mismatches with e2fsprogs 1.47.0 and 18 / 19 with 1.47.2 (Ubuntu 26.04), whose mke2fs turns `metadata_csum_seed` on by default. The builder now passes `^metadata_csum_seed` explicitly, and both versions write the recorded bytes (0 / 19 mismatches each). Nothing was re-recorded and the hash check is unchanged. The `forensic-tools` steps now run every test file and fail at the end, so one failing file no longer hides the next. |
| The full suite then failed 34 gate tests (`test_capability_registry`, `test_release_gate`, `test_tool_drift_closure`, `test_tool_version_probe`, `test_release_attestation`): five capabilities were stale. | full suite on 7c32318 | **Not a defect: the Capability Registry working as designed.** It digests the test code and fixtures behind each capability, and the builder fix changed `tests/support_files.py` and the fixture README. The evidence was re-recorded by the documented procedure, from the clean commit 7c32318 with the recorded tool versions installed: `run_capability_tests.py --require-clean` (58 passed, 0 not passed), `record-probe` (no drift), `generate`. `check --strict --probe-tools` passes and the five suites pass locally. No status was raised, no ceiling changed, and this is not an owner attestation. |
| The full suite on 37aab5d still failed 4 release-gate tests and the capability trace tests. | full suite on 37aab5d | **Environment, proven from the log; the gate was right.** (1) That job had no network namespace (only the `forensic-tools` job gave `unshare` a capability), so the tool probes failed (`ToolUnavailableError`) and the traced real-tool tests skipped. (2) It ran on 26.04, where mke2fs/debugfs are 1.47.2 and the evidence records 1.47.0, so `release-check` correctly reported drift. The job now runs on Ubuntu 24.04, the release environment's base (`env/rootfs.lock.json`: noble, e2fsprogs 1.47.0), with its own tools cache and the same `setcap` step. The gate, its tests and the evidence are unchanged. |
| **Product bug: behind a capability `unshare` every isolated tool lost its private TMPDIR.** The kernel runs a file-capability binary in secure-execution mode, and glibc then strips TMPDIR (and other "unsafe" variables) before `unshare` execs the tool, so tools fell back to the shared `/tmp`. | full suite on 030ac07: `test_environment_is_minimal_and_secrets_do_not_leak` (the child saw no TMPDIR), once that job's `unshare` carried the capability; reproduced locally as a non-root user | The analysis runner and `run_bounded` set the environment again inside the namespace with `/usr/bin/env -i`; an executable path containing `=` is refused. New tests `EnvironmentSurvivesACapabilityUnshare` (command shape, plus real runs through both paths that must see exactly the given environment). Against the old code as non-root they fail with the original test; with the fix all pass, as root and as non-root. `runner.py` is a recorded dependency, so the evidence was re-recorded from the clean commit 0548c0b (58 passed). The production worker runs as root, where no capability is involved. |
| The tool-trace test then reported `env` as an undeclared executable, and analyzers as not run through the isolated runner. | full suite on 754c6f0: `test_capability_tool_trace` | **Test follow-up to the fix above.** The trace recognised only `unshare --net -- <tool>`. It now also recognises the runner's `/usr/bin/env -i NAME=VALUE...` step and lists `env` as an untracked part of the isolation wrapper, with the reason, like `unshare`. Any other unexpected executable still fails it, and so does an analyzer that is not run through the runner. It passes as root and as non-root with a capability `unshare`. The file is not a registry dependency, so no evidence changed. |

The production image job passed on the 26.04 runner. Its isolation probe reported Landlock ABI 8, the filesystem confined, TCP denied by
Landlock and IPv4/IPv6 sockets denied by seccomp. Verdict: "filesystem confinement and socket filter in force".

## Found by running the real-tool tests as a NON-root user (2026-12-05)

The first `forensic-tools` run on the 26.04 runner skipped every real-tool test: `unshare --net` needs `CAP_SYS_ADMIN`, and the skip gate
failed the job as intended. Running the same tests locally as a non-root user, with and without network namespaces, found:

| Defect | Category | Fix and regression test |
|---|---|---|
| **The namespace probe did not match the confined run.** `net_isolation_available()` ran `unshare --net` without no_new_privs. A confined run sets no_new_privs (Landlock, seccomp) before exec'ing `unshare`, which makes the kernel ignore file capabilities. Where `unshare` works only through one (a non-root host with `setcap`), the probe said yes, the run recorded `network_namespace: true`, and then every confined tool (capa, FLOSS, yara, tshark, TSK recovery) failed to start. It failed closed (nothing ran unconfined) but it broke analysis on such hosts. | product bug | The probe is answered per condition, and a confined run asks for the no_new_privs answer. New tests `NetnsProbeMatchesTheConfinedRun`: the probe must equal what `unshare` really does under each condition, and a confined run must use the namespace only if it works under no_new_privs. tshark and deleted-file recovery then pass as non-root. |
| Tests treated "on PATH" as "usable". Worker tools run only inside a network namespace, so without one the planner (correctly) leaves the PDF and disk branches unplanned, and the tests indexed branches that did not exist (`KeyError: 'e0.pdf'`, `'e0.partitions'`). | test bug | The flags `tw.QPDF` and `tp.HAVE_TSK`, and the exiftool/mmls expectations in `test_engine_service`, mean "on PATH **and** the worker can isolate it", the product's own rule. Checked as non-root without namespaces (no failures) and with them (all pass). |
| The ext image builder's bytes depended on the builder's uid and umask (`mke2fs -d` copies them from the host files). Fixtures recorded as root failed as any other user. | test bug | Modes are pinned before `mke2fs`, the root directory owner with `-E root_owner=0:0`, other inodes with `debugfs sif ... uid/gid 0`. Every recorded image is byte-identical when built as root and as a non-root user. |

The CI job now gives the runner's `unshare` a file capability (an ephemeral runner, environment only), so the worker-path tests run
non-root with a real namespace. The tests that need root (rootful runc boundary, loop-mounted kernel deletion) run under `sudo` in their
own step. No test was skipped or loosened.

**Still open:**
- Item 7, a Debian setuptools quirk outside CI.
- A release. It needs the owner key and the lock machine's binaries, or a lock regenerated from this build and reviewed by the owner.
  Building from verified sources does not make these binaries the locked ones.
