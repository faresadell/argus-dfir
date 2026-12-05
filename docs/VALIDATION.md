# Validation: what is tested on what

Every validation result in ARGUS is labelled by the kind of input it used. A result on synthetic input is never presented as evidence about real data.

| Label | Meaning |
|---|---|
| **REAL** | data recorded on real systems by a third party (for example attack-simulation event logs) or real binaries; pinned by commit and SHA-256 |
| **SYNTHETIC** | fixtures ARGUS builds itself (`tests/fixtures/winfix.py`, the gcc-built `tests/fixtures/flare/fixture_src.py`, generated pcaps); the ground truth is known by construction |
| **MOCK** | a stand-in for an external program's output (recorded capa/FLOSS JSON, fake binaries used to test failure handling); tests ARGUS's handling only, never the tool |
| **REFERENCE** | an independent implementation compared on the same input (python-evtx, pySigma); test-only, own virtualenv, separate process |

## Windows event logs

| What | Input | Kind | Result (2026-12-04) | Where |
|---|---|---|---|---|
| EVTX decoding | EVTX-ATTACK-SAMPLES @ `4ceed2f4`, 278 files, 37,364 records | REAL + REFERENCE (python-evtx 0.8.1) | 37,364 / 37,364 records decoded and identical | `tests/integration/test_realdata_windows.py`, `tests/tools/evtx_compare.py` |
| Baseline Sigma rules | same | REAL, hand-reviewed ground truth | 18 expected findings, 0 FP, 0 FN; 4 expected non-findings hold; 2 rules not exercised | `tests/fixtures/realdata/evtx_attack_samples.json` |
| SigmaHQ rules | same + SigmaHQ @ `96881343` | REAL + REFERENCE (pySigma 2.3.0) | 2,275 rules: all agree under at least one `null` convention | `tests/tools/sigma_realdata.py` |
| Sigma semantics | events generated from each SigmaHQ rule | SYNTHETIC + REFERENCE | 2,300 / 2,300 agree | `tests/integration/test_sigma_reference.py` |
| Sigma unit semantics, decoder structures | hand-built events and EVTX chunks | SYNTHETIC | 17 tests | `tests/integration/test_engine_sigma.py` |

**How the ground truth was made.** Behaviours were searched in the decoded events by criteria independent of the rules: command-line patterns
for encoded PowerShell and shadow-copy deletion, and EventIDs with field values for 4648, 4698, 4719, 4732 and 4769. Each hit was read and judged.
The expected set is exact: any extra match fails the test as an unreviewed potential false positive.

**Tracked false positives and false negatives (baseline rules, real data).**

| Rule | Expected | Found | FP | FN | Note |
|---|---|---|---|---|---|
| encoded PowerShell | 1 | 1 | 0 | 0 | |
| shadow copy deletion | 1 | 1 | 0 | 0 | the `cmd /c` wrapper (record 67) is a by-design non-finding |
| admin group member added | 2 | 2 | 0 | 0 | |
| audit policy changed | 8 | 8 | 0 | 0 | |
| explicit credentials logon | 3 | 3 | 0 | 0 | 4 localhost 4648 events filtered by design |
| scheduled task created | 3 | 3 | 0 | 0 | |
| Kerberos RC4 service ticket | 0 | 0 | 0 | n/a | not exercised: only AES (0x12) tickets present |
| Defender real-time protection disabled | 0 | 0 | 0 | n/a | not exercised: only 1116/1117 present |

## Executables (capa, FLOSS)

| What | Input | Kind | Where |
|---|---|---|---|
| Real tools through the engine | gcc-built ELF from `fixture_src.py` | SYNTHETIC input, REAL tools (capa 10.0.0, FLOSS 3.2.0) | `test_engine_flare.py` (CI job `flare-tools`) |
| Output parsing and failure handling | recorded JSON, fake binaries | MOCK | `test_engine_flare.py` |
| Benign false-positive rate | 24 real benign binaries: Ubuntu 24.04 system tools and pip's distlib Windows launchers (`tests/fixtures/realdata/benign_executables.json`) | REAL input, REAL capa | `test_real_benign_executables_produce_no_capa_findings` (CI job `flare-tools`) |

**False positives found and fixed.** Under the original capa namespace table, **9 of 24** benign files carried at least one ARGUS finding:

| Namespace | Benign files |
|---|---|
| `collection/credit-card` | ls, grep, wget, python3, perl, bash |
| `communication/c2/file-transfer` | find, xargs, wget |
| `load-code/powershell` | curl, wget |
| `anti-analysis/*` | wget, python3, perl |

Those namespaces no longer produce findings. They are still listed as capabilities. The namespaces kept (malware-family, process injection,
persistence, impact) fired on **none**: 0 of 24. `git` was not analysed, because capa exceeded the run's CPU/memory limit; the result reports this.
This measures false positives only. Without a malware corpus, the false-negative rate of the reduced table is **not measured**.

No real malware corpus is used. Samples are never executed by ARGUS in any case: capa and FLOSS analyse statically, and FLOSS emulation is opt-in.

## Reproduce

    python3 -m venv /tmp/ref && /tmp/ref/bin/pip install -r tests/tools/requirements-reference.txt
    git clone https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES /tmp/evtx && git -C /tmp/evtx checkout 4ceed2f4706daf601c212a8f91c113dd85349a2c
    git clone https://github.com/SigmaHQ/sigma /tmp/sigma && git -C /tmp/sigma checkout 9688134317a26242bf6e3a1a047e2a4451fcd648
    ARGUS_EVTX_DATASET=/tmp/evtx ARGUS_REFERENCE_PYTHON=/tmp/ref/bin/python ARGUS_SIGMA_ORACLE_PYTHON=/tmp/ref/bin/python \
    ARGUS_SIGMA_REFERENCE_RULES=/tmp/sigma/rules/windows python3 -m pytest -s tests/integration/test_realdata_windows.py tests/integration/test_sigma_reference.py

The datasets are GPL-3.0 (logs) and DRL-1.1 (rules). They are not committed; only their hashes and reviewed expectations are.
