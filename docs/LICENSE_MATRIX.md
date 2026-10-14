# License Matrix

IMPORTANT: Licenses below are from general knowledge and were NOT verified against official
sources in this session (no network access to project sites). Every row is OPEN until its
license text and distribution terms are checked and recorded here with the date and reviewer.
Nothing marked OPEN may be bundled in a distributed build.

Verdict values: ALLOWED, ALLOWED-WITH-CONDITIONS, OPEN, REJECTED.

| Tool | Use | Believed license | Verdict | Notes |
|---|---|---|---|---|
| Volatility 3 | Memory analysis | Volatility Software License (non-OSI) | OPEN | Read the current official terms and redistribution rules before choosing integration and packaging |
| Plaso, dfVFS | Timeline, parsers, evidence access | Apache 2.0 | OPEN | Confirm each dependency of the Plaso stack |
| Sleuth Kit, libewf | Disk, filesystems, E01 | Mixed (IPL/CPL/GPL parts, LGPL) | OPEN | Per-component review |
| libyal libraries | EVTX, registry, prefetch, ESE, PFF | LGPL | OPEN | Linking and distribution obligations |
| EZ Tools | MFT, USN, LNK, jumplists, SRUM | MIT per tool | OPEN | Verify each tool; .NET runtime on Linux needs a compatibility test |
| TShark/Wireshark | PCAP | GPL-2.0 | OPEN | Distribution obligations apply even as a separate process |
| Zeek | PCAP | BSD | OPEN | |
| Suricata | PCAP/IDS | GPL-2.0 | OPEN | Optional |
| YARA, pefile, LIEF, capa, FLOSS, oletools | Static analysis | BSD, MIT, Apache variants | OPEN | |
| ExifTool | Metadata | Artistic/GPL | OPEN | Integrated as an external process (adapter `exiftool`), NOT vendored or redistributed; tested with 13.59 cloned from the project's GitHub repo. Verdict stays OPEN until the license text is checked. |
| runc, libseccomp | Container runtime for the analysis worker | Apache 2.0 (runc), LGPL-2.1 (libseccomp) as far as known | OPEN | Used as external binaries on the worker host (tested: runc 1.5.1), NOT bundled or redistributed; licence texts not verified |
| Hayabusa, Chainsaw | Sigma on EVTX | GPL-3.0 | OPEN | Alternative: pySigma plus own evaluator |
| Velociraptor, Dissect | Collection, analysis | AGPL | OPEN | Evaluate actual obligations; import-only of their output is the fallback |
| MemProcFS | Memory | AGPL | OPEN | Volatility is primary |
| KAPE | Triage collection | Not redistributable | REJECTED as bundled | Accept its output as import only; alternative UAC for Unix |
| ALEAPP, iLEAPP, mac_apt | Mobile, macOS | MIT | OPEN | |
| bulk_extractor, scalpel, photorec | Carving | Mixed | OPEN | |
| OpenSearch | Search | Apache 2.0 | OPEN | |
| MinIO | Object store | AGPL | OPEN | Alternatives: any S3 service with object lock |
| Redis | Queue | Source-available since 7.4 | OPEN | Alternatives: Valkey, RabbitMQ |
| WeasyPrint | PDF | BSD | OPEN | Arabic shaping must be tested |
| reportlab | PDF reports | BSD as far as known | OPEN | Used by `argus_core.reporting` (optional dependency, requirements/reporting.txt) |
| Pillow | Test-file generation only | HPND as far as known | OPEN | Test-only (requirements/test-files.txt) |
| cryptography | Argon2id password hashing | Apache-2.0 OR BSD-3-Clause as far as known | OPEN | Used by `argus_core.passwords` (requirements/auth.txt); tested only with 50.0.1 |
| starlette, uvicorn | HTTP API runtime | BSD-3-Clause as far as known | OPEN | `services/api` (requirements/api.txt); tested only with the system versions |
| pydantic | API request/response validation | MIT as far as known | OPEN | `services/api`; already present in the build environment |
| requests | API tests only | Apache-2.0 as far as known | OPEN | Test-only (requirements/api-test.txt) |
