# Ravnir Workstation (Windows, macOS, Linux)

[دليل البدء بالعربية](QUICKSTART_AR.md) is also included under docs in each archive.

One examiner, one machine. The API, the analysis runner and the console run as the user's own processes and listen on `127.0.0.1` only.
The console opens in the user's browser. There is no native window shell yet.

| Platform | Archive | Launcher |
|---|---|---|
| Windows 10/11 x64 | `ravnir-workstation-<v>-windows-x86_64.zip` | `ravnir-workstation.cmd init / start / stop / status` |
| macOS 11+ (Apple silicon) | `ravnir-workstation-<v>-macos-arm64.tar.gz` | `bin/ravnir-workstation ...` |
| Linux x86-64 (glibc 2.17+) | `ravnir-workstation-<v>-linux-x86_64.tar.gz` | `bin/ravnir-workstation ...` |

The Intel macOS job uses macos-15-intel. Choose the artifact for your CPU (X64 or ARM64).

## Build and test

Build on the platform you are packaging for (the console's standalone build holds native modules for that platform):

```
cd apps/web && npm ci && npm run build && cd -
python scripts/package_workstation.py              # dist/workstation/ravnir-workstation-<version>-<platform>.(zip|tar.gz) (+ .sha256)
python scripts/workstation_smoke.py dist/workstation/ravnir-workstation-*.(zip|tar.gz)
```

CI (`.github/workflows/workstation.yml`) does exactly this on `windows-latest`, `macos-latest` `macos-15-intel` and `ubuntu-latest` for every push, and
keeps successful archives as build artifacts for 14 days. It also runs `tests/unit/test_compat.py` on each platform.

The bundle is self-contained; nothing has to be installed on the examiner's machine:

- `python/`: a relocatable CPython 3.12 (python-build-standalone), pinned by release and SHA-256 in the packaging script; a mismatch
  stops the build;
- `lib/`: the Python dependencies, binary wheels only (no compiler runs), installed by that interpreter;
- `app/`: the Ravnir packages and data;
- `web/` and `node/`: the console's standalone build and the Node.js runtime that built it (its platform is checked);
- the launcher (`bin/ravnir_workstation.py`, one Python program for all three platforms, with a `.cmd` or shell wrapper),
  `MANIFEST.json` (versions of everything inside, the isolation statement for the platform) and `SHA256SUMS`.

It is **unsigned** until the final signing step with the owner's certificates (Authenticode on Windows; Developer ID and notarisation
on macOS). CI artifacts are previews and are not listed on the website: the download page lists only release-gated artifacts.

`workstation_smoke.py` runs the unpacked bundle the way a customer would. It checks:

- the checksums;
- `init`: secrets private to the user (POSIX: files 0600, folders 0700; Windows: an ACL naming only the user, inheritance removed), no
  password printed, a second `init` refused;
- `start`: only loopback sockets (`/proc/net` on Linux, `netstat` elsewhere);
- without a licence, the instance is read-only and case creation is refused;
- an Individual licence (one seat) signed by an ephemeral test key can be installed, the runner's service account takes no seat, and the
  examiner can create a case and ingest evidence (with CR/LF, NUL and Ctrl-Z bytes) with the correct SHA-256;
- `stop` leaves no process behind.

On 2026-12-18 it passed for the Linux bundle in this build container, as root. The Windows and macOS results are those of the CI run for
the commit (see the PR).

## Platform layer

Everything that differs between the platforms is in `packages/core/argus_core/compat.py`; tests in `tests/unit/test_compat.py`.

| Concern | Linux / macOS | Windows |
|---|---|---|
| Opening evidence and secrets without following links | `O_NOFOLLOW` | `lstat` check refusing symbolic links and reparse points, then open. Two steps, so weaker against a racing local attacker; the data folder is private to the user, which keeps other users out of that race. |
| Byte-exact reads and writes | default | `O_BINARY` on every open (text mode would rewrite CR/LF and stop at Ctrl-Z) |
| Owner-only secrets | mode 0600 / 0700, owner checked | a protected DACL with one entry, the user's SID, set when the folder is created (Win32 `SetFileSecurityW`); the file check requires a regular file |
| Exclusive locks | `flock` | `msvcrt.locking` |
| Stopping services | process group, SIGTERM then SIGKILL | `taskkill /T /F` (SQLite's journal keeps the database consistent) |
| Third-party analysis tools | Linux: Landlock + seccomp where available, recorded per run. macOS: no confinement backend; a tool needs network isolation (`unshare`), which macOS lacks, so it is refused by default; `run_bounded` does not set or claim RLIMIT_AS, which macOS does not enforce | never started: `run_isolated` and `run_bounded` refuse (fail closed). `analysis/runner.py` is fingerprinted by the Capability Registry, so it is left unchanged: `compat.windows_runner()` imports it with a stand-in for the missing `resource` module and swaps in a refusing `run_isolated` |

Ravnir's own parsers and rules (EVTX, registry hives, logs, cloud and identity exports, and the rest of the engine) run
in-process and behave the same on all three platforms.

## The `workstation` mode (`ARGUS_ENV=workstation`)

Workstation mode applies every production rule, with one difference: SQLite is allowed. It also adds rules of its own.

| Rule | Production | Workstation |
|---|---|---|
| Accounts (`ARGUS_AUTH=session`) | required in practice | **required** |
| Development identities, unsafe local worker, OIDC over plain HTTP | refused | refused |
| Argon2id floor | enforced | enforced |
| Licence | required (read-only without one) | required (read-only without one) |
| Database | PostgreSQL | SQLite (or PostgreSQL) |
| API address | TLS, allowed hosts | **loopback only**, no proxies, loopback CORS only |

Tests: `tests/unit/test_workstation_mode.py`.

## Accounts

`init` creates three accounts. Their passwords are generated into files only the user can read, and are never printed.

| Account | Role | Purpose |
|---|---|---|
| `admin` | admin | Licence and accounts. |
| `examiner` | examiner | Cases and evidence. |
| `argus-runner` | service | The analysis runner. |

The **service** role is new. It holds `engine.submit`, `engine.read` and self-service only. It occupies **no licensed seat**, and it can
never be given case access: the grant is refused, so it cannot do case work. Every request the runner executes still runs as its
requester. Docker deployments now create their runner account with this role as well.

Existing deployments whose runner account is an examiner keep working. An administrator can switch it to `service` to free the seat.

## Licence

Without a licence, the runner does not exit. It reports `waiting_for_licence`: `argus_runner status` exits 3, with the reason given. It
takes no work while it waits, and it starts serving by itself once an administrator installs a licence. The same behaviour applies after
expiry. Test: `tests/integration/test_runner_process.py::test_waits_for_a_licence_instead_of_crashing`.

## Limits

- **Analysis tools are not bundled.** On Linux, The Sleuth Kit, capa, FLOSS, ExifTool and qpdf are used if the host has them;
  otherwise they are reported as unavailable. Tool confinement uses the host kernel's Landlock and seccomp. Run the isolation probe on
  the target machine before relying on it.
- **No tool-based analysis on Windows or macOS.** Neither has a confinement backend in Ravnir, so third-party tools are not started there.
  Analyses that need one report the tool as unavailable, never a clean result.
- **Unsigned.** Code signing (Authenticode; Developer ID and notarisation) uses the owner's certificates. Until then Windows SmartScreen
  warns, and macOS refuses binaries from an archive opened with Finder (the README says to unpack with `tar`).
- **No native desktop window, auto-update or system service.** A Tauri shell is the planned next step (docs/ROADMAP.md §3).
