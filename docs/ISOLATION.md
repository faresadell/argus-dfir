# Execution isolation of external analysis tools

ARGUS runs third-party analysis programs over evidence: capa, FLOSS, yara, tshark, The Sleuth Kit and Volatility. They run as **separate processes**
through `engine/sandboxed.py` (`run_bounded`). This is **not** the worker sandbox (runc, `docs/THREAT_MODEL.md`). It is the strongest
confinement an unprivileged process can apply to itself. Every result carries an `isolation` record of what was **actually** enforced. A mechanism
this host cannot provide is reported as absent, never claimed.

## Layers

| Layer | Mechanism | Applies to | Recorded as |
|---|---|---|---|
| No shell, fixed argv | `subprocess` without a shell; callers cannot pass arguments, paths or rules | all | `shell: false` |
| Scrubbed environment | only `PATH`, `LC_ALL` and the run's own `HOME` / `TMPDIR` / `XDG_CACHE_HOME` | all | `env_scrubbed: true` |
| Resource limits | `RLIMIT_AS`, `RLIMIT_CPU`, `RLIMIT_FSIZE`, `RLIMIT_NPROC`, no core dumps | all | `rlimits` |
| Timeout | wall clock; the **whole process group** is killed | all | `timeout_s` and the result's `timed_out` |
| Output cap | bytes beyond the cap are dropped; JSON tools then fail closed ("not parsed") | all | `truncated` |
| Private run directory | a 0700 directory per run containing `input/` (a **0400 copy**: the evidence file itself is never exposed), `home/`, `tmp/`, `out/`; deleted afterwards | capa, FLOSS, yara, tshark, TSK fls/icat, Volatility | `private_dirs` |
| Input integrity | the copy's SHA-256 is checked after the run; if the tool changed it, the result is **discarded** | capa, FLOSS, yara, tshark, TSK fls/icat, Volatility | `input_copy_unchanged` |
| Filesystem | **Landlock**: read-only access to system paths, the tool's own tree, the tree of the interpreter that runs it (shebang or virtualenv `python`; never `/` or a top-level directory) and its rule sets; write access **only** to `home/` `tmp/` `out/`; `input/` is read-only even for root | capa, FLOSS, yara, tshark, TSK fls/icat, Volatility | `filesystem: {confined, mechanism, read_only, read_write}` |
| TCP | Landlock ABI ≥ 4: connect and bind denied (UDP is **not** covered by Landlock) | as above | `tcp_denied_by_landlock` |
| Internet and packet sockets | **seccomp** filter: `socket(2)` fails with `EACCES` for AF_INET, AF_INET6 and AF_PACKET (covers **UDP**); `io_uring` and any syscall through a non-native ABI (i386 compat, x32) are refused too, so the filter cannot be sidestepped; Unix sockets stay available; x86_64 and aarch64 | as above | `inet_sockets_denied_by_seccomp` |
| Network namespace | `unshare --net` when permitted: no interfaces except a down loopback | all | `network_namespace` |
| Signals and abstract sockets | Landlock ABI ≥ 6: no signals to, and no abstract-socket connections with, processes outside the sandbox | as above | `signals_and_abstract_sockets_scoped` |

**Fail closed.** If confinement was requested and Landlock (or the seccomp filter) is available, any failure while applying it aborts the exec. The tool never runs
unconfined when confinement was promised. If Landlock is unavailable (an old kernel, or a container whose seccomp profile blocks it), the record
says `filesystem: {confined: false, reason: ...}`.

## Proof

`tests/isolation/test_run_bounded_confinement.py` (gating CI job). Each restriction is tried by a probe program, and a **control** run without
the restriction shows the probe would have noticed. On this development host (kernel 6.18, Landlock ABI 7, root):
- denied: writing or deleting the input copy, reading a file outside the sandbox, writing `/tmp`, listing `/root`, reading the parent's
  `/proc/<pid>/environ`, signalling the parent, TCP to a local listener (with Landlock alone, and separately with the network namespace alone);
- enforced: memory, file-size and output caps, and the process-group kill on timeout, which also kills a grandchild;
- allowed: the private `HOME` and `TMPDIR`;
- a Python tool whose interpreter lives outside `/usr` (pyenv, `/opt`, CI tool caches) starts only because that interpreter's tree is
  granted; the control without it is refused by Landlock. This reproduces a failure first seen on GitHub runners.

As root, the 0400 mode alone does **not** stop a write. The control run shows the write succeeding and the hash check catching it. That is
why the input directory is protected by Landlock and the hash check stays in place.

The real tools work under this profile: capa 10.0.0 and FLOSS 3.2.0 (`test_engine_flare.py`, real-tool tests), and yara and tshark, whose output
is identical confined and unconfined (checked here 2026-12-04).

## TSK and Volatility (added 2026-12-04)

- `recovery.py`: fls and icat read a 0400 copy of the image inside one private run. Their read roots are the tools' own trees, never `/` or `/usr`.
  If the copy changes, the result is discarded. Verified with apt's TSK 4.12.1: `tests/integration/test_engine_deleted.py`, 4 tests, which
  assert `input_copy_unchanged` and the `confined` flag.
- `memanalysis.py`: Volatility 3 reads a 0400 copy. Its symbol cache lives in the run's `out/`. Read roots: the Volatility checkout, the
  operator's dependency directory, and this service's interpreter. A root of `/` or a top-level directory is refused, so a mis-set
  `ARGUS_VOL3_DIR` cannot widen the grant. Verified with Volatility 3 2.29.0 (development head, test-only checkout, never bundled): both real
  tests pass confined. That run surfaced the need for `/etc/mime.types`, which Python's `urllib` reads; it is now a system read path.
- Tool roots of `/` or one level (`/bin/<tool>`, `/usr/bin/<tool>`) are no longer granted as trees for any adapter. Before this fix, a
  binary installed directly under `/bin` would have been given read access to `/`.

## Production container (verified 2026-12-04)

Probe run inside the production image `argus:local` (`deploy/docker/Dockerfile.argus`): Docker 29.9.3 with its **default** seccomp
profile, `--network none`, as the image's non-root user (uid 10001), with no added capabilities or security options, on a host kernel 6.18.
- Landlock ABI 7 applied. Reading `/etc/shadow` and writing `/tmp` outside the run directory were denied, and TCP was denied.
- The seccomp socket filter installed (`NO_NEW_PRIVS` needs no privilege) and denied UDP and TCP sockets.
- `unshare --net` was **not** permitted (expected without extra privileges), so UDP is covered by seccomp alone.

Landlock comes from the **host kernel** (5.13+ for filesystem rules, 6.7+ for TCP, 6.12+ for signal scoping) and the engine's seccomp
profile. Check every deployment with the shipped probe, which exits non-zero if a layer is missing:

    docker compose -f deploy/docker/compose.yaml run --rm --no-deps --entrypoint python3 runner /opt/argus/bin/isolation_probe.py

## Not covered

- The seccomp filter denies socket creation by address family. A tool can still use Unix and netlink sockets. These reach only processes
  and the kernel inside the same host or container, never the network.
- On architectures other than x86_64 and aarch64, the filter is not installed. The record then says `inet_sockets_denied_by_seccomp: false`.
- The partition adapters (mmls/fls through `analysis/runner.py`) run under the separate analysis runner, not under this profile.
- Version probes (`--version`, `-V`, `-h`) run bounded but unconfined. They receive no evidence.
- Reads are allowed under `/usr`, `/lib*` and selected `/etc` files. A tool can read system files there, but cannot read case data, other
  evidence, keys or the service's environment.
