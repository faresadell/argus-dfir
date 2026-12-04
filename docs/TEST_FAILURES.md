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
| 2 | `test_capability_dependency_trace` ×6 (exiftool, fls, fls_partition, mmls, qpdf, untracked dependency) | The trace runs the real-tool tests to record the files each tool touches. Those tests skip without the tools, so the trace correctly refuses to call an incomplete trace a pass. | environment | Run on the lock machine or an identical image (`docs/RELEASE_ENVIRONMENT.md`). |
| 3 | `test_capability_tool_trace` setUpClass | Same as 2 (`test_sleuthkit_real` skipped). | environment | Same as 2. |
| 4 | `test_engine_graph` ×3 (cancellation, failure, timeout) | The shared helper `stale_worker_report` asserted qpdf `available`, although no PDF adapter is involved in graph tasks. | test bug | **Resolved.** The helper takes the adapter its caller needs. Graph tests need none, and they keep asserting their own precondition (graph computation `available`). Worker tests still require qpdf. 13 OK here. |
| 5 | `test_engine_service.test_discovery` | **Stale test.** It expected `unavailable` for a missing qpdf. Since the finer statuses were added the service reports `missing_dependency`, as the test's own exiftool line already expects. | test bug | **Fixed** in this batch: the expectation now matches the documented status. The status is unchanged and stays the more specific one. |
| 6 | `test_api_workflow`, `test_api_postgres_split_roles`: `test_health_ready_tools_and_openapi_need_no_secrets` | Both assert exiftool is reported `available` by the worker. exiftool is absent here. | environment | exiftool 13.59 installed. |
| 7 | `test_cli_engine.InstalledClient` setUpClass | `pip install` of `argus-client` with Debian's system setuptools fails (`AttributeError: install_layout`). This is a Debian-patched setuptools issue, not ARGUS code. | environment | Run in a virtualenv with upstream setuptools (CI does). Not reproduced in CI. |
| 8 | `test_release_attestation` ×2, `test_tool_drift_closure` (unit) | The release gate refuses because fls, mmls, exiftool and qpdf are missing, and it also checks binary hashes against the lock machine. | environment, **by design** | Run the release on the lock machine or an identical image. Ubuntu 24.04 apt has TSK 4.12.1 and exiftool 12.76, not the pinned 4.14.0 and 13.59, so apt alone cannot satisfy it. **The gate must not be bypassed or loosened.** |
| 9 | `test_tool_version_probe.test_the_real_environment_detects_every_tracked_tool` | Checks the real host; tools absent. | environment | As 8. The other 25 tests in the file were made hermetic in this batch. |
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

**Known limit (by design, not a defect).** With every optional tool configured, Volatility included, a plan needs 22 tasks per evidence item.
The request cap is 64 tasks, so one request holds at most 2 items. The API refuses a third item explicitly, with the computed bound.
`test_end_to_end_disk_executable_and_log_in_one_request` uses 3 items and passes in configurations without Volatility (21 × 3 = 63). The cap
is a resource policy and was **not** raised.

## What would turn the board green

A runner built from the release image, with TSK 4.14.0, exiftool 13.59 and qpdf 11.9.0 at the locked hashes. Items 1–4 and 6–10 depend only on
that. Two follow-ups would make items 1 and 4 independent of qpdf without weakening them; they are listed above.
