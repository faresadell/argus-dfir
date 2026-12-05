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

## Not built

- Vulnerability scanning of the SBOM (for example with Grype or OSV-Scanner) and a release gate on its result.
- Signing the SBOM and the images (cosign), and attaching the SBOM to a registry image as an attestation. Signing is part of the final
  release step, with the owner's key.
- The sandboxed worker's tools (Sleuth Kit, ExifTool, qpdf) on the dedicated worker VM: they are not in these images. Their versions are
  recorded by the tool registry (`docs/TOOL_ECOSYSTEM.md`).
