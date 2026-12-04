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
| Private run directory | a 0700 directory per run containing `input/` (a **0400 copy**: the evidence file itself is never exposed), `home/`, `tmp/`, `out/`; deleted afterwards | capa, FLOSS, yara, tshark | `private_dirs` |
| Input integrity | the copy's SHA-256 is checked after the run; if the tool changed it, the result is **discarded** | capa, FLOSS, yara, tshark | `input_copy_unchanged` |
| Filesystem | **Landlock**: read-only access to system paths, the tool's own tree, the tree of the interpreter that runs it (shebang or virtualenv `python`; never `/` or a top-level directory) and its rule sets; write access **only** to `home/` `tmp/` `out/`; `input/` is read-only even for root | capa, FLOSS, yara, tshark | `filesystem: {confined, mechanism, read_only, read_write}` |
| TCP | Landlock ABI ≥ 4: connect and bind denied (UDP is **not** covered by Landlock) | as above | `tcp_denied_by_landlock` |
| Network namespace | `unshare --net` when permitted: no interfaces except a down loopback | all | `network_namespace` |
| Signals and abstract sockets | Landlock ABI ≥ 6: no signals to, and no abstract-socket connections with, processes outside the sandbox | as above | `signals_and_abstract_sockets_scoped` |

**Fail closed.** If confinement was requested and Landlock is available, any failure while applying it aborts the exec. The tool never runs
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

## Not covered

- UDP and other non-TCP sockets are blocked only by the network namespace. Where `unshare --net` is not permitted (typical unprivileged
  containers), a tool could send UDP. The record shows `network_namespace: false`.
- Landlock in Docker depends on the engine's seccomp profile. The production image has **not** been verified here: check the `isolation`
  record of a run in the target deployment.
- The Sleuth Kit (`recovery.py`) and Volatility (`memanalysis.py`) adapters do not yet use the private-run confinement. Their records say
  `filesystem: not requested by this adapter`.
- Reads are allowed under `/usr`, `/lib*` and selected `/etc` files. A tool can read system files there, but cannot read case data, other
  evidence, keys or the service's environment.
