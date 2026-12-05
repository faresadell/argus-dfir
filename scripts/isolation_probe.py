#!/usr/bin/env python3
"""Report which tool-isolation layers THIS host or container actually enforces (docs/ISOLATION.md). Run it where ARGUS runs, for example:

    docker compose -f deploy/docker/compose.yaml run --rm --no-deps --entrypoint python3 runner /opt/argus/bin/isolation_probe.py

It starts one confined probe process that tries to read a protected file, write outside its private directories and open UDP/TCP sockets,
then prints what was denied and the isolation record ARGUS would attach to a result. It touches no evidence and needs no privileges.
Exit status: 0 when filesystem confinement and the socket filter are both in force, 1 otherwise (the output says which layer is missing)."""
import json
import os
import sys
from pathlib import Path

here = Path(__file__).resolve().parent
for cand in (here.parent / "packages" / "core", Path("/probe/core")):
    if (cand / "argus_core").is_dir():
        sys.path.insert(0, str(cand))
        break
from argus_core.engine import sandboxed as SB  # noqa: E402

PROBE = ("import socket, json\nr = {}\n"
         "for n, f in (('read_protected', lambda: open('/etc/shadow').read()), ('write_outside', lambda: open('/tmp/argus-probe-x', 'w').write('x')),"
         "('udp_socket', lambda: socket.socket(socket.AF_INET, socket.SOCK_DGRAM)), ('tcp_socket', lambda: socket.socket(socket.AF_INET, socket.SOCK_STREAM))):\n"
         "    try:\n        f(); r[n] = 'allowed'\n    except Exception as e:\n        r[n] = 'denied: ' + type(e).__name__\nprint(json.dumps(r))")


def main() -> int:
    report = {"uid": os.geteuid(), "landlock_abi": SB.landlock_abi(), "network_namespace_available": SB.net_isolation_available(),
              "seccomp_socket_filter_supported": SB.seccomp_inet_supported()}
    with SB.private_run(b"probe", "argus-isoprobe-") as pr:
        try:
            r = SB.run_bounded([sys.executable, "-I", "-c", PROBE], env_extra=pr.env, timeout_s=30,
                               confine=pr.confinement(list(dict.fromkeys([os.path.realpath(sys.base_prefix), os.path.realpath(sys.prefix)]))))
            report["probe"] = json.loads(r["stdout"] or b"{}") if r["exit_code"] == 0 else {"exit_code": r["exit_code"], "stderr": r["stderr"].decode()[-400:]}
            report["isolation_record"] = {k: r["isolation"].get(k) for k in ("filesystem", "tcp_denied_by_landlock", "inet_sockets_denied_by_seccomp",
                                                                              "signals_and_abstract_sockets_scoped", "network_namespace")}
        except Exception as e:                                        # a confinement that cannot be applied refuses to start the tool (fail closed)
            report["probe"] = f"confined run refused to start: {type(e).__name__}: {e}"
            report["isolation_record"] = {}
    rec = report["isolation_record"]
    ok = bool((rec.get("filesystem") or {}).get("confined")) and bool(rec.get("inet_sockets_denied_by_seccomp"))
    report["verdict"] = "filesystem confinement and socket filter in force" if ok else "INCOMPLETE: see isolation_record for the missing layer"
    print(json.dumps(report, indent=1, default=str))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
