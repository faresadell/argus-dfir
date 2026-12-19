# License Matrix

Verified 2026-10-15 in the Phase 7 build environment (Linux, Python 3.13). This is an engineering record of what the license
files and package metadata SAY, not legal advice; a lawyer must confirm distribution obligations before any release is shipped.

Verdict values: ALLOWED (as used today), ALLOWED-WITH-CONDITIONS, OPEN (not verified, must not be bundled), REJECTED.
"Source" is where the license text was read. Nothing below is vendored into this repository: every component is an external
dependency installed by the operator, so Ravnir itself currently redistributes none of them.

## A. Components Ravnir uses today (verified)

| Component | Version checked | Use | License (as stated by the source) | Source read | Verdict | Conditions / notes |
|---|---|---|---|---|---|---|
| PostgreSQL server + libpq | 16.15 (Ubuntu 24.04 package) | database | PostgreSQL License (Debian `copyright`: "PostgreSQL", plus Tcl/regex parts) | `/usr/share/doc/postgresql-16/copyright` | ALLOWED | external service, not redistributed |
| psycopg | 3.3.6 (git a67654d1e7afbf9b3a619557838f62de1c790e7c) | PostgreSQL driver (pure-Python over libpq) | **LGPL-3.0** | `LICENSE.txt` of the official repository checkout | ALLOWED-WITH-CONDITIONS | dynamic use as an unmodified library is the normal case; if Ravnir were ever shipped as a frozen bundle, LGPL relinking/notice obligations must be reviewed. Not modified here |
| runc | 1.5.1 (commit 8f2685a4…, spec 1.3.0, go1.27.1) | container runtime for the worker | Apache-2.0 | `LICENSE` of tag v1.5.1 (git clone) | ALLOWED | external binary; Apache-2.0 requires the license/NOTICE if redistributed |
| libseccomp | 2.5.5 (libseccomp2 2.5.5-1ubuntu3.1) | linked by runc | LGPL-2.1 | `/usr/share/doc/libseccomp2/copyright` | ALLOWED-WITH-CONDITIONS | shared library used by the system runc; not redistributed by Ravnir |
| The Sleuth Kit (`fls`) | 4.14.0, built from the official release tarball `sleuthkit-4.14.0.tar.gz` (sha256 `fb6ea1801bcfc4c7d3a283d7592c6bd65add655411749513b5c429b86541e9a9`, from github.com/sleuthkit/sleuthkit releases) with `--disable-java --disable-shared --enable-static` and no optional libraries (no libewf/afflib/zlib/libvmdk/libvhdi) | ext2/3/4 file listing with timestamps, run as a separate process in the sandbox | per component, per the `licenses/` directory and `README.md`: the file system tools (`tools/fstools`, which contains `fls`; its source header says "distributed under the Common Public License 1.0") and the library derive from TCT/TASK under the IBM Public License 1.0 and the Common Public License 1.0; `srch_strings` and `fiwalk` are GPL (NOT copied into the rootfs); the library uses MIT and BSD-3-clause parts; `licenses/` also carries Apache-2.0 and GPLv2/v3 texts | `licenses/README.md`, `README.md` ("LICENSE" section), header of `tools/fstools/fls.cpp` | ALLOWED-WITH-CONDITIONS | not vendored; only `fls` plus libc/libstdc++/libm/libgcc is copied into a local rootfs by `build-rootfs --fls`. CPL 1.0 requires that a redistributor makes the source of the distributed program available and states the licence; distributing that rootfs makes the operator a distributor. Not reviewed by a lawyer |
| The Sleuth Kit (`mmls`) | 4.14.0, the same build as `fls` (same tarball and sha256) | DOS/MBR partition table listing, run as a separate process in the sandbox | per its source header `tools/vstools/mmls.cpp`: "distributed under the Common Public License 1.0" (README: "Other tools in the tools directory are Common Public License") | `tools/vstools/mmls.cpp`, `README.md` | ALLOWED-WITH-CONDITIONS | not vendored; only `mmls` plus libc/libstdc++/libm/libgcc is copied by `build-rootfs --mmls`; same CPL 1.0 distribution conditions as `fls` |
| qpdf | 11.9.0 (Ubuntu 11.9.0-1build1) | PDF structure/JSON extraction, run as a separate process in the sandbox | Apache-2.0 (`qpdf --copyright`; `/usr/share/doc/qpdf/copyright` also lists MIT-style bundled SHA-2 files `libqpdf/sph/*`, no longer built in the Debian package) | `qpdf --copyright`, `/usr/share/doc/qpdf/copyright` | ALLOWED | not vendored; the binary and its shared libraries are copied into a local rootfs by `build-rootfs --qpdf`; distributing that rootfs makes the operator a distributor of qpdf and its libraries (their licences apply) |
| ExifTool | 13.59 (git 2200871d9cef988051d2a99d67df3bda6cbb30a8) | metadata extraction, run as a separate process in the sandbox | "same terms as Perl itself (either the Perl Artistic License or GPL)" (README); `LICENSE` file is the GPL-3.0 text | `README` and `LICENSE` of the official repository checkout | ALLOWED-WITH-CONDITIONS | not vendored; `build-rootfs` copies it into a local rootfs on the operator host. Distributing that rootfs would make the operator a distributor and requires choosing/complying with one of the offered licenses |
| cryptography | 50.0.1 | Argon2id password hashing | Apache-2.0 OR BSD-3-Clause | package metadata + `LICENSE*` files in dist-info | ALLOWED | |
| starlette | 1.6.0 | HTTP API | BSD-3-Clause | dist-info `LICENSE.md` | ALLOWED | |
| uvicorn | 0.53.0 | HTTP server | BSD-3-Clause | dist-info `LICENSE.md` | ALLOWED | |
| pydantic / pydantic-core | 2.13.5 / 2.46.5 | API validation | MIT | dist-info `LICENSE` | ALLOWED | |
| anyio, h11, annotated-types | 4.15.1, 0.16.0, 0.8.0 | transitive (ASGI stack) | MIT | dist-info | ALLOWED | |
| click, idna | 8.5.0, 3.20 | transitive | BSD-3-Clause | dist-info | ALLOWED | |
| typing-extensions | 4.16.0 | transitive | PSF-2.0 | dist-info | ALLOWED | |
| requests (test only) | 2.34.2 | API tests | Apache-2.0 | dist-info `LICENSE`, `NOTICE` | ALLOWED | not a runtime dependency; transitive urllib3 2.8.0 (MIT), charset-normalizer 3.5.1 (MIT), certifi 2026.7.22 (**MPL-2.0**, file-level copyleft, unmodified) |
| httpx2 (test only) | 2.13.1 | `starlette.testclient` in the billing and API tests | BSD-3-Clause | package metadata (License-Expression) | ALLOWED | not a runtime dependency; transitive anyio, idna, httpcore2, truststore not separately reviewed here |
| Pillow (test only) | 12.3.0 | synthetic test images | MIT-CMU | dist-info `LICENSE` | ALLOWED | test-only; transitive cffi 2.1.1 (MIT-0) and pycparser 3.0 (BSD-3-Clause) belong to cryptography |
| reportlab (optional) | 5.0.1 | PDF reports | BSD-style (`LICENSE`) | dist-info `LICENSE` | ALLOWED-WITH-CONDITIONS | **the wheel also ships fonts under other licenses**: `DarkGarden` is GPL-2.0-or-later and `bitstream-vera` has its own license (files `reportlab/fonts/*copying*`, `bitstream-vera-license.txt`). Ravnir never loads them (it registers system DejaVu fonts, or Helvetica). Redistributing the reportlab wheel as-is would carry those licenses; a source-built install without them avoids it |
| DejaVu Sans (system font, optional) | system package | PDF text | "bitstream-vera" (Debian `copyright` of fonts-dejavu-core) | `/usr/share/doc/fonts-dejavu-core/copyright` | ALLOWED-WITH-CONDITIONS | only referenced by path, never redistributed by Ravnir; if an image bundles the font, the Vera license text and its naming/sale restrictions apply |

Not covered by this table: the operating-system image the operator chooses, Python itself (PSF-2.0, not verified here), and any
tool added in the future. A new dependency must be added here, with its source and version, before it is merged.

## B. Planned tools (NOT used by the code yet; licenses below are unverified beliefs, every row is OPEN)

Nothing marked OPEN may be bundled in a distributed build.

| Tool | Use | Believed license | Verdict | Notes |
|---|---|---|---|---|
| Volatility 3 | Memory analysis | Volatility Software License (non-OSI) | OPEN | Read the current official terms and redistribution rules before choosing integration and packaging |
| Plaso, dfVFS | Timeline, parsers, evidence access | Apache 2.0 | OPEN | Confirm each dependency of the Plaso stack |
| Sleuth Kit 4.14.0 | Disk, filesystems (`mmls`, `fls`) | IPL/CPL for the fstools/vstools used; GPL parts not built or copied | VERIFIED (4.14.0 build, no libewf/afflib/zlib) | Built from the sha256-pinned release tarball; separate process |
| libewf | E01 | LGPL | OPEN | Not built |
| libyal libraries | EVTX, registry, prefetch, ESE, PFF | LGPL | OPEN | Linking and distribution obligations |
| EZ Tools | MFT, USN, LNK, jumplists, SRUM | MIT per tool | OPEN | Verify each tool; .NET runtime on Linux needs a compatibility test |
| TShark/Wireshark | PCAP | GPL-2.0 | OPEN | Distribution obligations apply even as a separate process |
| Zeek | PCAP | BSD | OPEN | |
| Suricata | PCAP/IDS | GPL-2.0 | OPEN | Optional |
| YARA 4.5.8 | Static analysis (`yara.scan`) | BSD-3-Clause (COPYING read in the pinned source tree) | VERIFIED | Built from source, runs as a separate bounded process; only the Ravnir-authored rule file is used, no third-party rules bundled |
| pefile (reference only) | Test oracle for the PE parser | MIT | VERIFIED (test-only) | Not a runtime dependency, not bundled; used from a local checkout when present |
| corkami PE corpus | Test inputs for the PE parser | license NOT verified | OPEN | Never committed or redistributed; tests skip when absent |
| LIEF, oletools | Static analysis | MIT / Apache variants | OPEN | Not used (capa and FLOSS: VERIFIED and integrated, see Phase 25) |
| Hayabusa, Chainsaw | Sigma on EVTX | Hayabusa: **AGPL-3.0** (LICENSE read, Phase 25); Chainsaw: GPL-3.0 (believed) | Hayabusa REJECTED for bundling; Chainsaw OPEN | Alternative: own Sigma evaluator over the Ravnir EVTX parser |
| Velociraptor, Dissect | Collection, analysis | AGPL-3.0 (both LICENSE files read, Phase 25) | REJECTED for bundling | Import of their output / API to a customer-run server only after legal review (Phase 25) |
| MemProcFS | Memory | AGPL | OPEN | Volatility is primary |
| KAPE | Triage collection | Not redistributable | REJECTED as bundled | Accept its output as import only; alternative UAC for Unix |
| ALEAPP, iLEAPP, mac_apt | Mobile, macOS | MIT | OPEN | |
| bulk_extractor, scalpel, photorec | Carving | Mixed | OPEN | |
| OpenSearch | Search | Apache 2.0 | OPEN | |
| MinIO | Object store | AGPL | OPEN | Alternatives: any S3 service with object lock |
| Redis | Queue | Source-available since 7.4 | OPEN | Alternatives: Valkey, RabbitMQ |
| WeasyPrint | PDF | BSD | OPEN | Arabic shaping must be tested |

### Sleuth Kit: findings from the source and package files (Phase 11)
Read from the actual 4.14.0 tree used for the build; these are quotations and observations, not legal conclusions, and nothing here was reviewed by a lawyer.
- `licenses/README.md`: `tsk/` descends from The Coroner's Toolkit (IBM Public License 1.0, 1997-1999) via TASK (Common Public License 1.0, 2002-2003) into The Sleuth Kit; `README.md` "LICENSE": file system tools (`tools/fstools`) under the IBM license and CPL, `srch_strings` and `fiwalk` under the GPL, "other tools in the tools directory" CPL, the library uses MIT and BSD-3-clause parts. `fls.cpp` and `mmls.cpp` headers state CPL 1.0.
- `licenses/cpl1.0.txt`, section 3 ("Requirements"): a contributor distributing the Program in object code form under its own licence agreement must, among other things, disclaim warranties and liability, state that differing provisions are offered by that contributor alone, and state that source for the Program is available and how to obtain it. Whether and how this applies to an operator who distributes a rootfs containing `fls`/`mmls` is a question for the operator's own review.
- The static library contains `tsk/base/md5c.c` carrying an RSA Data Security, Inc. MD5 notice ("License to copy and use this software is granted provided that it is identified as the RSA Data Security, Inc. MD5 Message-Digest Algorithm ..."); `tsk/auto/guid.cpp` is MIT (Graeme Hill). These end up inside the linked binaries; their notices are in the source tree, not in the rootfs. Items such as SHA-1/CRC and XGetopt are marked in `licenses/README.md` as public-domain-style sources.
- Only `fls` and `mmls` are copied into the rootfs; the GPL tools (`srch_strings`, `fiwalk`) are NOT copied, and no Sleuth Kit code is vendored in this repository. The rootfs does not currently carry a copy of the licence texts or of a source offer: that is an open item for anyone who distributes it.

### Phase 12 (partition-aware `fls`)
No new third-party component is added: `fls` (Sleuth Kit 4.14.0, same build) is reused and still runs as a separate process; e2fsprogs 1.47.0 is used only to build test fixtures and is not shipped in the rootfs. Open, unchanged from Phase 11: licence texts, source availability, notices and obligations for anything distributed in the rootfs (see the Sleuth Kit findings above) still need review; no legal conclusion is drawn here and the rootfs must NOT be treated as distribution-ready.

| Volatility 3 (2.28.3) | Memory (`volatility.banners`) | Volatility Software License 1.0 (copyleft for Additions / software built with it; not OSI) | REVIEWED - legal review required before redistribution | Separate process, never bundled; operator-installed (ARGUS_VOL3_DIR) |
| Wireshark/TShark | Network dissection (`tshark.dissect`) | GPL-2.0-or-later | OPEN | Adapter only, tool not installed here; separate process only |
| Ravnir-authored Windows parsers (EVTX, regf, LNK, Prefetch) | Windows artifacts | Project license | n/a | Written from public format descriptions; no third-party code copied |

## Phase 24 additions (web console, container images)

Read 2026-12-04 from installed package metadata (`importlib.metadata` inside the built `argus:local` image; `package.json` of the installed
npm packages). Same caveat as above: an engineering record, not legal advice.

| Component | Version checked | Use | License (as stated) | Verdict | Conditions / notes |
|---|---|---|---|---|---|
| jsonschema (+ referencing, rpds-py, attrs, jsonschema-specifications) | 4.26.0 (0.37.0, 2026.9.1, 26.1.0, 2025.9.1) | engine contract/result validation | MIT | ALLOWED | was imported but undeclared before Phase 24; now in `requirements/core.txt` |
| psycopg-binary | 3.3.6 | container image only: psycopg's C implementation with **libpq and its dependencies bundled** in the wheel (`psycopg_binary.libs/`) | LGPL-3.0-only (psycopg) | ALLOWED-WITH-CONDITIONS | **The image redistributes it**, unmodified, as a separate shared library. Distributing the image makes the distributor responsible for the LGPL notice/source offer and for the licences of the bundled libraries (libpq: PostgreSQL License; OpenSSL: Apache-2.0; others listed in the wheel). Must be reviewed before images are published |
| reportlab | 5.1.3 | PDF reports | BSD (per its `license.txt`) | ALLOWED | |
| Next.js | 16.5.0 | web console framework (bundled into the console image) | MIT | ALLOWED | |
| React / React DOM | 19.3.1 | web console | MIT | ALLOWED | |
| three | 0.187.0 | procedural operations room, locally bundled | MIT | ALLOWED | preserve apps/web/public/three-license.txt |
| qrcode.react | 4.2.0 | local authenticator setup | ISC and MIT (Nayuki) | ALLOWED | preserve apps/web/public/qrcode-notices.txt |
| lucide-react | 1.87.0 | icons in the console | ISC | ALLOWED | |
| Base images `python:3.13-slim`, `node:22-alpine`, `postgres:16` | as pulled 2026-12-04 | container bases | Debian / Alpine packages under their own licences (GPL, LGPL, MIT and others) | ALLOWED-WITH-CONDITIONS | publishing derived images redistributes those packages; keep the base images' notices and provide sources on request. Not audited package by package |
| Playwright | 1.63.0 | test only (end-to-end) | Apache-2.0 | ALLOWED | not shipped |

## Phase 25 additions (tool ecosystem: FLARE tools)

Every licence below was read from the project's own LICENSE file at the pinned commit, and from each installed distribution's metadata
(`importlib.metadata`, in the virtualenv `scripts/install_flare_tools.sh` creates). The tools are **separate programs in their own virtualenv**,
run by `engine/flare.py` through `run_bounded`. Ravnir never imports them. Shipping them inside the container image is redistribution: keep the
Apache-2.0 `LICENSE`/`NOTICE` files that the wheels and repositories carry, which the image does because it copies the virtualenv and repositories
whole. Legal review is still needed before the first commercial release, as for every row in this file.

| Component | Version / pin | Use | License (as stated) | Verdict | Conditions / notes |
|---|---|---|---|---|---|
| capa (flare-capa) | 10.0.0 (PyPI) | `capa.analyze`: capability identification, ATT&CK/MBC mapping | Apache-2.0 (`LICENSE.txt`, wheel metadata) | ALLOWED | separate process; NOTICE/LICENSE kept |
| capa-rules | commit `805f9eac` (tag v10.0.0), tree sha256 `7fff862d…` | rule set for capa | Apache-2.0 (`LICENSE.txt`) | ALLOWED | rules are data executed by capa; installed unmodified, verified by tree hash |
| capa FLIRT signatures | capa commit `85813ebc` (v10.0.0) `sigs/`, tree sha256 `2c094af0…` | library-function identification | Apache-2.0 (`sigs/README.md`: "same license as capa"; generated by Mandiant, not derived from IDA's signatures) | ALLOWED | |
| FLOSS (flare-floss) | 3.2.0 (PyPI) | `floss.strings` | Apache-2.0 (`LICENSE.txt`, wheel metadata) | ALLOWED | emulation mode off by default (policy, not licence) |
| vivisect, viv-utils, dncil, python-flirt, intervaltree, msgpack, tenacity, sortedcontainers, ida-netnode | 1.3.2, 0.8.1, 1.0.2, 0.11.1, 3.2.1, 1.2.4, 9.2.1, 2.4.0, 3.0 | transitive (disassembly, .NET, FLIRT) | Apache-2.0 | ALLOWED | |
| dnfile, pefile, pyelftools, rich, ruamel.yaml, PyYAML, pydantic(-core), humanize, halo, spinners, log-symbols, termcolor, tabulate, xmltodict, binary2strings, six, questionary, idapro, ida-hcli, truststore, platformdirs, wcwidth, markdown-it-py, mdurl, rich-click, typing-inspection, annotated-types, anyio, h11 | as installed (see `pip list` in the tools venv) | transitive | MIT (pyelftools: Public Domain) | ALLOWED | `idapro`/`ida-hcli` are MIT-licensed Python stubs for optional IDA integration; no IDA Pro component is installed or used |
| networkx, click, httpx, httpcore, idna, msgspec, protobuf, pycparser, zstandard, cxxfilt, funcy, colorama, prompt_toolkit, Pygments, pyasn1(-modules), semantic-version, packaging | as installed | transitive | BSD-2/3-Clause | ALLOWED | |
| certifi, tqdm | 2026.11.20, 4.70.1 | transitive | MPL-2.0 (tqdm: MPL-2.0 AND MIT) | ALLOWED-WITH-CONDITIONS | file-level copyleft: unmodified, source available upstream |
| ida-settings | 3.5.2 | transitive (optional IDA integration) | no licence field in its metadata | OPEN | unused at run time by Ravnir; confirm its licence or exclude it before redistribution |

### Evaluated and not integrated (Phase 25)

| Project | Licence (read) | Decision |
|---|---|---|
| AtlasFO/Atlas-Community | PolyForm Noncommercial 1.0.0 / PolyForm Free Trial | **REJECTED**: no code, rules or assets in the commercial product; architecture reference only unless a commercial licence is obtained |
| fox-it/dissect | AGPL-3.0 | REJECTED for bundling; design reference only |
| Yamato-Security/hayabusa | AGPL-3.0 | REJECTED for bundling; own Sigma evaluation over the Ravnir EVTX parser is planned (Sigma rules: DRL-1.1, attribution, to verify) |
| Velocidex/velociraptor | AGPL-3.0 | not bundled; optional connector to a customer-run server only after legal review |
| google/timesketch | Apache-2.0 | interoperability only: Ravnir writes the Timesketch JSONL import format; no code used |
| EricZimmerman/MFTECmd | MIT | deferred (.NET runtime); candidate test oracle |
| log2timeline/plaso | Apache-2.0 (libyal deps LGPL-3.0) | candidate optional specialist (next batch) |
| NationalSecurityAgency/ghidra | Apache-2.0 (+ bundled third-party components) | deferred: JDK, size; capa covers static capability identification |
| langgraph / crewAI / openai-agents-python | MIT | ideas only; the Ravnir engine and policy stay authoritative |

Doing this through an API, a subprocess or a separate service does **not** by itself remove licence obligations (AGPL §13 in particular).

### Phase 25b: Sigma evaluation

| Component | Version | Use | License | Verdict | Notes |
|---|---|---|---|---|---|
| PyYAML | 6.0.x | loading Sigma rules (`yaml.safe_load` only) | MIT (dist-info `LICENSE`) | ALLOWED | added to `requirements/core.txt` |
| Ravnir Sigma evaluator (`engine/sigma.py`) | - | rule evaluation over the Ravnir EVTX parser | project licence | n/a | written from the public Sigma specification (public domain); no code from Hayabusa, Chainsaw, pySigma or any backend |
| Ravnir baseline rules (`deploy/sigma/argus`, 8 rules) | - | shipped detections | project licence | n/a | authored for Ravnir from public Windows event documentation; no SigmaHQ rule text |
| SigmaHQ rules | commit `96881343` (2026-12-02), evaluated only | optional operator rule directory (`ARGUS_SIGMA_RULES`) | Detection Rule License 1.1 (`LICENSE` read) | NOT BUNDLED | the operator supplies and licenses their copy; DRL 1.1 requires attribution of rule authors in derived outputs. Ravnir reports the rule source file, title and id for every match. Legal review needed before shipping any SigmaHQ rule. |


### Phase 25c: reference validation (TEST-ONLY components and data; nothing below ships in Ravnir)

| Component | Version / commit | Use | License | Verdict | Notes |
|---|---|---|---|---|---|
| pySigma | 2.3.0 | reference Sigma evaluator in tests (`tests/tools/sigma_oracle.py`) | LGPL-2.1 | TEST-ONLY | own virtualenv (`tests/tools/requirements-reference.txt`), separate process; never imported by Ravnir, never shipped |
| pySigma-backend-sqlite | 2.3.0 | the oracle's SQL backend | LGPL-3.0 | TEST-ONLY | as above |
| python-evtx | 0.8.1 | reference EVTX decoder in tests (`tests/tools/evtx_oracle.py`) | Apache-2.0 | TEST-ONLY | as above. Apache-2.0 would allow bundling, but it is not needed: Ravnir has its own parser |
| EVTX-ATTACK-SAMPLES | `4ceed2f4` | real Windows event logs for validation | GPL-3.0 | NOT COMMITTED | fetched at a pinned commit by CI. The repository holds only file names, SHA-256 hashes, record counts and reviewed expectations (`tests/fixtures/realdata/evtx_attack_samples.json`); these are facts about the data, not the data. No GPL content is distributed. |
| SigmaHQ rules | `96881343` | reference rule corpus for the comparisons | DRL-1.1 | NOT COMMITTED | fetched at a pinned commit by CI; see the Phase 25b row |
