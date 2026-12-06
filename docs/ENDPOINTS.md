# Endpoints and governed collection

ARGUS can collect files from enrolled endpoints into a case. The scope is deliberately narrow:
- An endpoint agent reads files that match one of the **reviewed collection profiles** shipped with the build, and only when a **signed job**
  asks for them.
- It runs no commands, has no remote shell, follows no symbolic links, opens no listening port and talks only to the configured server.
- Collected files become ordinary evidence of the case: they are hashed, checked against the hash the agent declared, and recorded in chain
  of custody with the endpoint, profile and source path.

**Not built:** live response beyond file collection and the read-only Linux process and network snapshots (memory acquisition), containment actions such as host isolation, and
signed agent packages. See "What this does not do" below.

## Flow

1. **Enrollment token (administrator).**
   - `POST /v1/endpoint-enrollment-tokens` with a label and a validity of 1 to 168 hours.
   - The token (`aet_…`) is shown **once**, together with the deployment's **job public key**. Only its SHA-256 is stored.
   - A token enrolls exactly one endpoint. This is enforced by a UNIQUE constraint, so two concurrent enrollments cannot both succeed.
   - Unused tokens can be revoked.
2. **Enrollment (agent).**
   - Run `argus_endpoint.py enroll --server https://… --token aet_… --job-key <public key>`.
   - With `--job-key`, the agent refuses to enroll if the server presents a different key. This pins the key the administrator saw.
   - The server returns an endpoint credential (`aep_…`) once, and stores only its hash.
   - The agent writes its state file with mode 0600 and refuses to start if the file is readable by others.
   - A refused enrollment (used, revoked or expired token) is audited.
3. **Collection request (examiner, case member).**
   - `POST /v1/cases/{case_id}/collections` with `endpoint_id`, `profile_id` and a reason.
   - The profile must exist and match the endpoint's platform. The endpoint must not be revoked, and the case's evidence must not have
     been disposed of.
   - The server signs the job body with the deployment's Ed25519 job key: `format`, `job_id`, `endpoint_id`, `profile_id`, `profile_version`,
     `profile_sha256`, `issued_at` and `expires_at`.
   - Jobs expire after 24 hours.
4. **Approval.** Profiles marked `requires_approval` (shell history, browser history) wait for a **different examiner** to approve. A
   rejection needs a note. Until it is approved, the job is not delivered.
5. **Run (agent).** `argus_endpoint.py run` sends a heartbeat, then fetches its jobs; fetching marks them delivered. For each job the
   agent checks:
   - the signature against the pinned key;
   - that the job is addressed to this endpoint and has not expired;
   - that the profile exists in **its own catalogue** with the same SHA-256 and version.

   If any check fails, it refuses the job and says why. A compromised or impersonated server therefore cannot widen collection beyond what
   the agent already ships with.
6. **Collection.**
   - The agent expands each glob and checks every match with `lstat`. Symbolic links and non-regular files are skipped and reported.
   - Each file is copied into a private spool **while it is hashed**, so the uploaded bytes are exactly the hashed bytes.
   - Each file is uploaded with its logical path, declared SHA-256 and modification time.
7. **Server checks, per file:**
   - the job belongs to this endpoint and is being collected;
   - the profile has not changed since the job was issued;
   - the path matches one of the profile's globs segment by segment (`*` never crosses a directory; `..`, backslashes and NUL are
     refused);
   - the path is not a duplicate, and the file is within the per-file, file-count and total-size limits;
   - the requester **still** holds `evidence.ingest` on the case (access revoked in the meantime blocks the upload);
   - the ingest pipeline compares the declared hash with its own.

   A refused path is audited as `endpoint.upload_refused`.
8. **Completion.**
   - The agent sends a manifest: collected (path, SHA-256), skipped (with reason) and errors.
   - The server compares the claimed pairs with what it received. If they are equal, the job is `completed`. Any difference makes it
     `failed` with reason `manifest_mismatch`, listing what is missing on either side.
   - A job never looks complete when files went missing.

Job states: `pending_approval`, `ready`, `delivered`, `completed`, `failed`, `rejected`, `cancelled`, `expired`. Examiners can cancel a job
that has not finished. Revoking an endpoint stops its credential at once, and its pending jobs are never delivered.

## Collection profiles

Profiles live in `deploy/collectors/*.yml`.

A profile has these fields:
- `id`, `version`, `title`, `platform` (`linux`, `windows` or `macos`) and `description`;
- `requires_approval`;
- limits: `max_files`, `max_file_bytes` and `max_total_bytes`;
- `items`, each an absolute glob with a description;
- optionally `privacy_note` and `limitations`.

Unknown keys are refused. Globs have three rules:
- they must be absolute, using forward slashes (Windows globs start with a drive, such as `C:/`);
- they may not contain `..`, `**` or empty segments;
- the first directory must be literal.

| Profile | Platform | Approval | What it collects |
|---|---|---|---|
| `linux_auth_logs` | Linux | no | auth.log / secure and rotations |
| `linux_system_logs` | Linux | no | syslog / messages and rotations, kern.log |
| `linux_persistence` | Linux | no | passwd/group, sudoers, crontabs, systemd service and timer units (not `/etc/shadow`) |
| `linux_shell_history` | Linux | **yes** | bash/zsh history of root and users |
| `browser_history` | Linux | **yes** | Chrome, Edge, Chromium and Firefox history databases of users under /home |
| `windows_event_logs` | Windows | no | Security, System, Application, Sysmon, PowerShell, Task Scheduler and RDP session EVTX |
| `windows_prefetch` | Windows | no | Prefetch files |
| `macos_logs` | macOS | no | system.log and rotations, install.log (not the unified log) |
| `linux_process_list` | Linux | **yes** | read-only process snapshot built by the agent from /proc (see "Snapshots") |
| `linux_network_connections` | Linux | **yes** | read-only TCP/UDP socket snapshot from /proc/net with owning processes (see "Snapshots") |

### Snapshots

A profile may add `snapshots: [process_list]` or `snapshots: [network_connections]`. A snapshot is a record the agent builds itself with fixed code; the profile only switches it on.
No command or script is ever named or run.

`process_list` (Linux only) reads, for each process:
- `/proc/<pid>/stat`: name, state, parent, start time (boot time + start ticks, UTC);
- `/proc/<pid>/status`: user ID and thread count;
- `/proc/<pid>/cmdline`: at most 4 KiB per process;
- the `exe` and `cwd` links, with readlink.

It never reads `environ`, memory or file descriptors. Fields it cannot read stay null with the reason. It records at most 8,192 processes. It
is uploaded as one JSON file under the exact path `snapshot:process_list.json`, which no glob can produce, and the server accepts that path only
for a profile that declares the snapshot. It is not taken with `--root`, since a mounted image has no running processes.

The engine classifies it as `process_list` and the Linux artifacts agent applies the `proc_*` rules:
- memfd or deleted executables;
- executables in world-writable directories;
- kernel-thread masquerade;
- a shell started by a service process;
- the shell-history command patterns.

Command lines are redacted in tool output and reports; the collected file keeps them as recorded, which is why the profile needs a second
examiner's approval.

`network_connections` (Linux only) reads `/proc/net/tcp`, `tcp6`, `udp` and `udp6`: local and remote address and port, state, user ID and
socket inode. It maps each inode to the process holding it by reading the `socket:[inode]` links under `/proc/<pid>/fd`, with readlink only;
no file a process holds is opened. The owner's name and executable link are recorded. Sockets whose owner the agent cannot see (no root, or
closing sockets) have a null owner and are counted. It records at most 20,000 sockets, covers only the agent's network namespace, and is
uploaded as `snapshot:network_connections.json`.

The engine rules are:
- `net_shell_external_connection`: a shell or relay holding a connection to an external address;
- `net_suspicious_executable_socket`: a deleted, memfd or world-writable executable talking out or listening on all interfaces.

Listeners and external connections are recorded as observations, with the remote address in `data.ip`, so IOC sweeps over investigations
match them.

`GET /v1/collection-profiles` lists them with the SHA-256 of each file. A test checks that no shipped profile can reach `/etc/shadow`, SSH
private keys or the SAM hive.

Each profile states its own limitations. Examples:
- `windows_event_logs`: on a running system the event log service holds the files open, so a plain copy can fail. The failure is reported as
  an error, never as an empty log. Collect from a mounted image or export with wevtutil instead.
- `linux_auth_logs`: systems that log only to the journal have no auth.log.

## Security model

| Concern | Control |
|---|---|
| Stolen enrollment token | Single use, expires (≤ 7 days), revocable; stored as SHA-256 only |
| Stolen endpoint credential | Revocable at once; stored as SHA-256 only; valid only on `/v1/agent/*` and only for its own jobs |
| User token used as an agent, or agent credential used as a user | Refused (401): the routes use different authenticators |
| Malicious or impersonated server | Agent pins the job key, verifies every job and runs only profiles that match its own catalogue byte for byte |
| Malicious agent | Server accepts only profile paths, within limits, re-checks the requester's access, verifies hashes and compares the manifest |
| Over-collection of personal data | Personal-data profiles need a second examiner's approval; every request carries a reason; all of it is audited |
| Flooding | Agent routes are rate limited per endpoint (`ARGUS_RATE_AGENT_PER_MIN`, default 600); enrollment uses the login limit |
| Evidence tampering in transit | HTTPS (HTTP is refused except to a loopback address); declared hash compared with the server's |

Permissions:
- `endpoint.read` (examiners and administrators): profiles and the endpoint inventory.
- `endpoint.manage` (administrators): enrollment tokens and revocation.
- `endpoint.collect` (examiners): request, approve, reject and cancel collections.
- `collection.read` (examiners only): collections are case content.

Licensing: `endpoint.manage` and `endpoint.collect` need the `endpoints` feature, which the individual plan does not include. Enrollment
also needs it. Reads stay available with any licence state.

Storage: migration 0016 adds six append-only tables (`endpoint_enrollment_tokens`, `endpoint_token_revocations`, `endpoints`,
`endpoint_revocations`, `collection_jobs`, `collection_job_events`). Triggers reject update, delete and truncate on all six. The
`endpoint_status` table (last heartbeat) is operational state and the only one the API may update.

Audit actions:
- `endpoint.enrollment_token_created`, `endpoint.enrollment_token_revoked`, `endpoint.enrollment_refused`;
- `endpoint.enrolled`, `endpoint.revoked`;
- `endpoint.collection_requested`, `_approved`, `_rejected`, `_cancelled`, `_delivered`, `_artifact`, `_completed`, `_failed`;
- `endpoint.upload_refused`.

Heartbeats are not audited, so they cannot flood the chain.

The job signing key is created on first use at `<data dir parent>/keys/endpoint-jobs.ed25519`, with mode 0600 and `O_EXCL`. The server
refuses to use it if group or others can read it. Back it up with the deployment. If it is lost, enrolled agents must be re-enrolled to pin
the new key.

## Reference agent

`apps/endpoint-agent/argus_endpoint.py` needs Python 3.9 or later, `cryptography` and PyYAML. It does not import the ARGUS server code.

```
argus_endpoint.py enroll --server https://argus.example --token aet_… --job-key <base64> [--ca ca.pem] [--state /var/lib/argus-endpoint]
argus_endpoint.py run [--once] [--interval 60] [--catalog deploy/collectors] [--root /mnt/image]
```

`--root` reads every profile path under a mounted file system, for example a disk image mounted read-only, instead of the live system. The
path reported to the server is still the profile's path.

## What this does not do

- No remote shell, command execution or script execution. There is no way to add one through a profile. A profile can switch on only a
  snapshot the agent itself implements (today: `process_list`, read from /proc); it cannot name a command.
- No memory acquisition.
- No containment or other actions on endpoints. The `endpoint.action` licence permission exists but nothing implements it.
- No VSS or raw-disk reads, so locked files are not collected, and no registry hive or journal collection.
- No signed agent packages or automatic agent updates. They need the owner's signing key in the final signing phase.
- The agent was tested on Linux only. Windows and macOS runs and service installation are not verified.
- Endpoints are global to the deployment. Per-team scoping comes with organisations.
- No job-key rotation.
- Uploads and completion of one job are serialised by a lock **inside one API process**. The API runs as one process by default; if
  several API processes share a database, two concurrent uploads to the same job could exceed its file-count or size limit. The manifest
  check still catches files missing on either side.

## Tests

- `tests/unit/test_endpoints.py` (18 tests):
  - profile and glob validation, segment-wise path matching, secrets never reachable;
  - signing and tamper detection, key file mode;
  - single-use enrollment, hashes only in the database;
  - revocation, platform matching, the full collection with custody and manifest, manifest mismatch;
  - cross-endpoint isolation, the two-person rule, the requester losing access, case scoping;
  - append-only storage and licence gating (individual plan).
- `tests/api/test_api_endpoints.py` runs the **real agent as a subprocess** against a real server over a temporary `--root`:
  - enrollment once, and the state file mode;
  - credential separation;
  - an end-to-end collection with a symlink skipped and a missing glob reported;
  - refusal of out-of-profile uploads, approval;
  - the agent refusing tampered, misaddressed and catalogue-mismatched jobs;
  - plain HTTP to a remote host refused, revocation.
- `tests/unit/test_process_list.py`: the agent's procfs reader on a fake /proc (environments never read), a REAL /proc snapshot of the test
  host parsed by the engine, the snapshot profile and path rules, and the parser's flags and redaction.
- `tests/api/test_api_endpoints.py::test_06b` and `test_06c`: the real agent takes live process and network snapshots after a second
  examiner's approval; under `--root` it refuses and reports why.
- `tests/integration/test_engine_linux.py::test_process_list_snapshot` and `test_network_connections_snapshot`: the `proc_*` and `net_*`
  rules end to end, secrets absent from the report.
- The network part of `tests/unit/test_process_list.py` covers:
  - /proc/net hex addresses, including IPv6 and IPv4-mapped;
  - socket owners on a fake procfs;
  - a REAL /proc/net round trip;
  - the parser's flags.
- `tests/security/test_authorization.py`: the permission matrix for the 13 fleet operations.
- PostgreSQL:
  - migration 0016, append-only triggers, single-use constraint and check constraints;
  - every fleet statement prepared on a real server.
- Web e2e: an administrator creates a token in the console, the real agent enrolls, an examiner requests a collection, and the agent
  collects one file while a symlink is skipped.
