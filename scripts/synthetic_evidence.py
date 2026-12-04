#!/usr/bin/env python3
"""Write SYNTHETIC demo evidence built from known values: a Linux auth log and a small PCAP of the same SSH brute force, a Windows event
log (EVTX) with one encoded-PowerShell process start and benign noise, and a minimal Windows executable whose import table names a
classic process-injection API set.

These files are fabricated for demonstrations and end-to-end tests. They are not real-world evidence and must never be
presented as such. The values match tests/integration/test_engine_forensics.py (ground truth: 203.0.113.5 brute-forces
root over SSH, logs in at 10:00:08Z, then creates the account "backdoor"; the capture shows the same peer on port 22).

EVTX ground truth: exactly one ARGUS baseline Sigma rule matches ("PowerShell started with an encoded command", record 301); the notepad
process start (record 302) matches none. The executable is built by tests/fixtures/pefix.py: an inert 1-section PE with no code to run.

usage: synthetic_evidence.py OUT_DIR
"""
import os
import socket
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tests"))
from fixtures import winfix as W  # noqa: E402
from fixtures.pefix import build_pe  # noqa: E402

T0 = 1764324000                                     # 2025-11-28T10:00:00Z
ATTACKER = "203.0.113.5"                            # RFC 5737 documentation range


def _eth_ip(proto: int, src: str, dst: str, l4: bytes) -> bytes:
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(l4), 1, 0, 64, proto, 0, socket.inet_aton(src), socket.inet_aton(dst))
    return b"\0" * 12 + b"\x08\x00" + ip + l4


def make_pcap(pkts: list) -> bytes:
    out = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    for ts, p in pkts:
        out += struct.pack("<IIII", int(ts), int((ts % 1) * 1e6), len(p), len(p)) + p
    return out


PCAP = make_pcap([
    (T0 + 0.5, _eth_ip(17, "10.0.0.5", "10.0.0.1", struct.pack(">HHHH", 5353, 53, 8 + 29, 0) + struct.pack(">HHHHHH", 1, 0x100, 1, 0, 0, 0) +
                       b"\x04evil\x07example\x03com\x00" + struct.pack(">HH", 1, 1))),
    (T0 + 3, _eth_ip(6, ATTACKER, "10.0.0.5", struct.pack(">HHIIBBHHH", 50000, 22, 0, 0, 0x50, 2, 1000, 0, 0))),
    (T0 + 9, _eth_ip(6, ATTACKER, "10.0.0.5", struct.pack(">HHIIBBHHH", 50000, 22, 0, 0, 0x50, 16, 1000, 0, 0))),
])
LOG = "".join(f"2025-11-28T10:00:{s:02d}+00:00 srv sshd[10]: Failed password for root from {ATTACKER} port 50000 ssh2\n" for s in range(1, 7)) + \
    f"2025-11-28T10:00:08+00:00 srv sshd[10]: Accepted password for root from {ATTACKER} port 50000 ssh2\n" \
    "2025-11-28T10:01:00+00:00 srv useradd[11]: new user: name=backdoor, UID=1001, GID=1001\n" \
    "Nov 28 10:02:00 srv sshd[12]: Failed password for bob from 198.51.100.7 port 1 ssh2\nunrelated line\n"


SYSMON = "Microsoft-Windows-Sysmon/Operational"


def make_evtx() -> bytes:
    def ev(rid, sec, data):
        return dict(provider="Microsoft-Windows-Sysmon", event_id=1, level=4, ts=W.ft(2025, 11, 28, 10, 5, sec), record_id=rid, channel=SYSMON,
                    computer="WS-01", data=data)
    return W.build_evtx([
        ev(301, 10, [("Image", "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"), ("CommandLine", "powershell.exe -NoP -enc SQBFAFgA"),
                     ("ParentImage", "C:\\Windows\\explorer.exe")]),
        ev(302, 20, [("Image", "C:\\Windows\\System32\\notepad.exe"), ("CommandLine", "notepad.exe notes.txt"), ("ParentImage", "C:\\Windows\\explorer.exe")]),
    ])


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    out = sys.argv[1]
    os.makedirs(out, exist_ok=True)
    with open(os.path.join(out, "synthetic-auth.log"), "w") as f:
        f.write(LOG)
    with open(os.path.join(out, "synthetic-capture.pcap"), "wb") as f:
        f.write(PCAP)
    with open(os.path.join(out, "synthetic-sysmon.evtx"), "wb") as f:
        f.write(make_evtx())
    with open(os.path.join(out, "synthetic-injector.exe"), "wb") as f:
        f.write(build_pe(["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "ExitProcess"]))
    print(out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
