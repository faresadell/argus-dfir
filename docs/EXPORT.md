# Signed case export

A signed export packs a case's records into one ZIP file that a third party (counsel, a court, an insurer, another lab) can check
**without access to your ARGUS server**. The file is signed with your deployment's own key, never with a vendor key.

## Setting up the server

Create the signing key once, on the server, as the ARGUS service user:

```sh
python -m argus_core.export keygen --out /etc/argus/export-signing.pem      # Ed25519, mode 0600, never overwrites an existing file
export ARGUS_EXPORT_SIGNING_KEY_FILE=/etc/argus/export-signing.pem
```

`keygen` prints the key's **fingerprint** (SHA-256 of the public key). Publish it through a channel the recipients trust, for example
your letterhead, your website, or the covering letter of each export. The server refuses a key file that is a symlink or is readable by
group or others. Without a key, export is refused: ARGUS never produces an unsigned export.

Back up the key separately from the database. If it leaks, create a new one, publish the new fingerprint, and tell recipients that
bundles signed by the old key after the leak date must not be trusted.

## Exporting

- Console: case overview → **Signed export** → **Export and sign** (case members). The card shows the fingerprint.
- API: `POST /v1/cases/{case_id}/export` returns `application/zip`, with `X-Manifest-SHA256` and `X-Signing-Key-Fingerprint` headers.
- CLI: `python -m argus_core.cli case-export --case <id> --out case.zip` (writes mode 0600, never overwrites).

Only examiners who are members of the case can export it (permission `case.export`). Administrators cannot, because of separation of
duties. Each export is recorded in the case's audit trail (`case_exported`) with the manifest's SHA-256 and the key fingerprint.

## Contents

| File | Contents |
|---|---|
| `manifest.json` | Format, case id and name, creation time and actor, SHA-256 and size of every other file, parts that were left out and why, the key fingerprint |
| `manifest.sig` | Ed25519 signature over the exact bytes of `manifest.json` |
| `signing-key.pub` | The public key (PEM) |
| `case.json` | The case's current state and its full, append-only history |
| `evidence.json` | Every evidence record: id, original file name, SHA-256, SHA-1, size, acquisition details, state |
| `custody/<evidence id>.json` | The custody events of each item and the result of verifying their hash chain |
| `activity.json` | Every audit-chain entry concerning the case |
| `findings.json` | Findings with their status and reviews |
| `reports/<id>.json` | Each stored case report, after re-checking its recorded SHA-256 |
| `incidents/<id>.json` | Incident reports for the case |
| `investigations/<id>.json` | Reports of finished investigations. Unfinished ones are listed under `omitted` in the manifest |
| `VERIFY.txt` | How to verify, in plain words |

**Evidence bytes are not included.** Evidence is often large, and sharing it is a separate decision with its own controls. The
recipient checks their own copies against `evidence.json` (see below).

## Verifying (for the recipient)

Needs Python 3 and the `cryptography` package. Nothing inside the bundle is extracted to disk or executed.

```sh
python -m argus_core.export verify case.zip --fingerprint <fingerprint from the producer> [--evidence-dir <your evidence copies>]
```

Exit status 0 means:
- the signature over `manifest.json` is valid;
- every file has exactly the size and SHA-256 the manifest lists, no listed file is missing, and no unlisted file was added;
- with `--fingerprint`: the bundle was signed by that key;
- with `--evidence-dir`: for every evidence item there is a file in that directory with the same SHA-256.

Without `--fingerprint`, the verifier only proves the bundle is unchanged since it was signed **by the key it contains**. Anyone can
make such a bundle with their own key, so always pin the fingerprint you received out of band.

## Tests

- `tests/unit/test_export.py`: an intact bundle verifies and is byte-for-byte reproducible; a modified, added or removed file, an edited
  manifest, a bundle re-signed by another key (caught by the fingerprint pin), unsafe member names and a non-ZIP file are all rejected;
  evidence-directory matching; key-file rules (0600, no symlink, never overwritten).
- `tests/api/test_api_case_export.py`: refused when not configured; a member's export verifies with the server's fingerprint, includes the
  report and custody files, contains no evidence bytes, matches local evidence copies, and is audited; a non-member and an administrator
  are refused.
- `tests/e2e/test_cli_authentication.py`: CLI export, refusal without a key, no overwrite, non-member refused, standalone verifier exit 0.
- Console e2e: the downloaded bundle verifies against the fingerprint shown on the page.

## Not built

- Trusted timestamps (RFC 3161) on the signature. Today the creation time is the server's clock, recorded in the manifest and in the
  audit chain.
- Including evidence bytes, or encrypting the bundle for a named recipient.
- Signing with a key held in an HSM or a cloud KMS.
