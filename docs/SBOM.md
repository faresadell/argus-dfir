# Software bill of materials (SBOM)

`scripts/sbom.sh` writes a CycloneDX 1.5 JSON SBOM for the shipped images:

```sh
docker build --secret id=build_ca,src=... -f deploy/docker/Dockerfile.argus -t argus:local .   # build the images first
docker build -f deploy/docker/Dockerfile.web -t argus-web:local .
scripts/sbom.sh [VERSION] [OUTPUT]       # default: git describe, dist/sbom/argus-<version>.cdx.json (dist/ is git-ignored)
```

## What it lists

| Group | Source | Contents |
|---|---|---|
| `api-image` | inside `argus:local` (`scripts/sbom.py inventory`) | Python distributions as installed (importlib.metadata), Debian packages (`/var/lib/dpkg/status`), the CPython version |
| `web-image` | `argus-web:local` | Alpine packages (`/lib/apk/db/installed`), the Node.js version |
| `web-console` | `apps/web/package-lock.json` | Production npm dependencies only (no `dev` packages), each with its lockfile integrity hash (SHA-512) and download URL |

The SBOM lists what is **installed**, not what the requirements files allow. The Python requirements are version ranges, so two builds on
different days can differ. That is why the SBOM is made from each built image, per release.

The images run with `--network none` and `--read-only`; the script changes nothing in them.

## Licences

Each component's licence is copied as the package declares it: the PEP 639 `License-Expression`, else the `License ::` classifiers, else a
short `License` field, and the `license` field of npm and apk. Nothing is guessed: a package that declares no licence has no licence in the
SBOM. These declarations are **not** a legal review. `docs/LICENSE_MATRIX.md` records the reviewed licences.

## Verification

- `tests/unit/test_sbom.py`: document structure, package URLs (PyPI name normalisation, scoped npm names, deb and apk with distro),
  integrity hashes, dev dependencies excluded, no invented licences, and the real lockfile.
- An SBOM generated from the local images (203 components: 26 Python, 87 Debian, 69 npm, 19 Alpine, 2 runtimes) passed the strict
  CycloneDX 1.5 JSON schema validator of `cyclonedx-python-lib`. That validation was run by hand. It is not part of the test suite,
  because the library is not a project dependency.

Distro packages built from a differently named source package (`libssl3` from `openssl`) carry the source in the purl `upstream` qualifier
and in the properties `argus:source_package` and `argus:source_version`, read from the dpkg `Source:` field and the apk `o:` field.
Security advisories for Debian, Ubuntu and Alpine are keyed by the source package, so the vulnerability gate needs it.

## Vulnerability gate

`scripts/vuln_gate.py` checks an SBOM against OSV advisory data. The matching runs on the release machine, and the SBOM never leaves it.

```sh
scripts/vuln_gate.py fetch --sbom dist/sbom/argus-1.2.3.cdx.json --out dist/osv      # public OSV exports (PyPI, npm, Debian, Ubuntu, Alpine)
scripts/vuln_gate.py check --sbom dist/sbom/argus-1.2.3.cdx.json --osv dist/osv \
    --waivers release/vuln_waivers.json --report dist/vuln/argus-1.2.3.json          # exit 0 pass, 1 fail, 2 error
```

`fetch` downloads `<ecosystem>/all.zip` from the public OSV bucket. Only the ecosystem names appear in the requests; no package list is
sent. The files are about 40 MB for PyPI, 220 MB for npm, 43 MB for Debian, 10 MB for Alpine and 930 MB for Ubuntu. `check` works offline
on a directory of those files, or of plain advisory JSON. It hashes every input file into the report and never extracts zip members.

How a decision is made:

| Step | Rule |
|---|---|
| Match | PyPI by PEP 503 name; npm by name; Debian, Ubuntu and Alpine by **source** package and source version, in the advisory ecosystem of the image's release (`Debian:12`, `Ubuntu:24.04:LTS`, `Alpine:v3.22`) |
| Affected | The version is listed explicitly, or falls in an `ECOSYSTEM`/`SEMVER` range (`introduced`, `fixed`, `last_affected`, `limit`) compared with the ecosystem's own ordering: PEP 440 (`packaging`), semver, dpkg (`verrevcmp`), apk. `GIT` ranges need commit data and are not used |
| Severity | The advisory's own: GHSA `database_specific.severity`, else the CVSS v3 base score computed from the vector. None: counted as `--unknown-as` (default `high`) |
| Fail | Any unwaived finding at or above `--fail-on` (default `high`); advisory data older than `--max-age-days` (default 7); any component that could not be evaluated, unless `--allow-unevaluated` |
| Not gated, still reported | Withdrawn advisories (ignored); `pkg:generic` runtimes (listed as out of scope); with `--ignore-unfixed`, findings with no fixed version yet |
| Waiver | `{id, package, reason, expires, approved_by}` in `release/vuln_waivers.json`: one advisory (or alias) for one package (purl without version), at most a year ahead. Expired or incomplete waivers do not apply and are listed |

Every option used is written into the report's `policy`, so a relaxed run cannot pass for a strict one.

A component is **unevaluated**, never assumed clean, when:
- the data has no advisories for its ecosystem release; or
- a version in its advisories cannot be ordered. For example, `python-apt` advisories use Debian versions on PyPI.

Real-data run (2026-12-06, this development container, not a product image):
- 1,048 components (this host's Python and Ubuntu 24.04 packages, plus the web console's production npm dependencies) against 339,767 OSV
  advisories took 70 s, with a peak memory of 305 MB.
- The web console's npm dependencies had no findings.
- The host's packages had 6,639 findings. That is a statement about this container, which is not shipped.
- 2 advisories for `python-apt` were reported as unevaluated.

The dpkg ordering was compared with `dpkg --compare-versions` on 400 random pairs of installed versions, with 0 mismatches.

Tests: `tests/unit/test_vuln_gate.py` covers:
- matching, severities and blocking;
- waivers valid, expired and incomplete;
- unevaluated components and `--allow-unevaluated`;
- stale data, unparsable versions and `last_affected`;
- Ubuntu LTS naming, `--ignore-unfixed` and CLI exit codes;
- hostile zip member names;
- the source package in the SBOM.

The fixtures are synthetic.

## Not built

- Running the gate inside `scripts/release_gate.py`. It is a separate release step, because it needs advisory data downloaded within the
  last week and the release gate must run offline. The release checklist (`docs/OWNER_SIGNING_AR.md`) lists it before signing.
- Signing the SBOM and the images (cosign), and attaching the SBOM to a registry image as an attestation. Signing is part of the final
  release step, with the owner's key.
- The sandboxed worker's tools (Sleuth Kit, ExifTool, qpdf) on the dedicated worker VM: they are not in these images. Their versions are
  recorded by the tool registry (`docs/TOOL_ECOSYSTEM.md`).

## Preview integrity

On master the Preview integrity workflow builds both images and inventories them by commit. A separate pinned Ubuntu runner checks committed evidence before regenerating it, compares stable outputs and runs release-check. Download receipt, inventory and preview-provenance from the same successful run. Verify each subject with `gh attestation verify FILE --repo faresadell/Ravnir`. This GitHub provenance covers the image SBOM and evidence records only. Desktop binaries remain unsigned. Commercial release still requires owner attestation on the owner's machine and the vulnerability gate below the release procedure.
