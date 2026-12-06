# ARGUS Workstation (Linux)

One examiner, one machine. The API, the analysis runner and the console run as the user's own processes and listen on `127.0.0.1` only.
The console opens in the user's browser. There is no native window shell yet.

## Build and test

```
cd apps/web && npm ci && npm run build && cd -
scripts/package_workstation.sh                     # dist/workstation/argus-workstation-<version>-linux-x86_64.tar.gz (+ .sha256)
python3 scripts/workstation_smoke.py dist/workstation/argus-workstation-*.tar.gz --python 3.12
```

The bundle contains:

- the ARGUS packages and data;
- the Python dependencies as binary manylinux wheels, one tree each for Python 3.11, 3.12 and 3.13 (no compiler runs, and the launcher
  uses the interpreter it finds);
- the console's standalone build with the Node.js runtime;
- the launcher, `MANIFEST.json` (versions of everything inside) and `SHA256SUMS`.

It is **unsigned** until the final signing step with the owner's key.

`workstation_smoke.py` runs the unpacked bundle the way a customer would. On 2026-12-06 it passed for Python 3.11, 3.12 and 3.13, in this
build container, as root. It checks:

- the checksums;
- `init`: secret files 0600, data folder 0700, no password printed, a second `init` refused;
- `start`: only loopback sockets;
- without a licence, the instance is read-only and case creation is refused;
- an Individual licence (one seat) signed by an ephemeral test key can be installed, the runner's service account takes no seat, and the
  examiner can create a case and ingest evidence with the correct SHA-256;
- `stop` leaves no process behind.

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

- **Analysis tools are not bundled.** The Sleuth Kit, capa, FLOSS, ExifTool and qpdf are used if the host has them; otherwise they are
  reported as unavailable. Tool confinement uses the host kernel's Landlock and seccomp. Run the isolation probe on the target machine
  before relying on it.
- **Linux x86-64 only**, glibc 2.28 or newer, and Python 3.11 to 3.13 must be installed.
- **Windows and macOS are not built.** Each needs an isolation backend that passes the isolation suite. Code signing (Authenticode;
  Developer ID and notarisation) uses the owner's certificates.
- **No native desktop window, auto-update or system service.** A Tauri shell is the planned next step (docs/ROADMAP.md §3).
