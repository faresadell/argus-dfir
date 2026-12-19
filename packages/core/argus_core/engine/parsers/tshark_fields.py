"""Normaliser for `tshark -T fields` output (tab-separated). Pure text parsing: the dissection itself is done by the external tshark binary in a sandbox (see engine/netanalysis.py).
Column order is fixed by FIELDS; rows with a different column count are counted as malformed, never interpreted."""
from __future__ import annotations

FIELDS = ("frame.number", "frame.time_epoch", "frame.protocols", "ip.src", "ip.dst", "ipv6.src", "ipv6.dst", "dns.qry.name", "http.host", "tls.handshake.extensions_server_name")
MAX_ROWS = 500_000
MAX_NAMES = 500


def parse(text: str) -> dict:
    chains: dict = {}
    talkers: dict = {}
    dns: dict = {}
    http: dict = {}
    sni: dict = {}
    smb: dict = {}
    first_frames: dict = {}
    rows = malformed = 0
    first = last = None
    for line in text.splitlines():
        if not line.strip():
            continue
        cols = line.split("\t")
        if len(cols) != len(FIELDS):
            malformed += 1
            continue
        rows += 1
        if rows > MAX_ROWS:
            break
        frame, ts, chain, v4s, v4d, v6s, v6d, q, host, name = cols
        try:
            t = float(ts)
            first = t if first is None else min(first, t)
            last = t if last is None else max(last, t)
        except ValueError:
            malformed += 1
        chains[chain] = chains.get(chain, 0) + 1
        s, d = v4s or v6s, v4d or v6d
        if s and d:
            talkers[(s, d)] = talkers.get((s, d), 0) + 1
        protocols = set(chain.split(":"))
        smb_protocol = "smb2" if "smb2" in protocols else "smb" if "smb" in protocols else ""
        for key, store, v in (("dns_names", dns, q), ("http_hosts", http, host), ("tls_sni", sni, name),
                              ("smb_protocols", smb, smb_protocol)):
            for one in v.split(","):
                if one and (one in store or len(store) < MAX_NAMES):
                    store[one] = store.get(one, 0) + 1
                    if len(frame) <= 9 and frame.isascii() and frame.isdigit() and 0 < int(frame) <= 200000:
                        first_frames.setdefault(key, {}).setdefault(one, int(frame))
    top = lambda m, n: dict(sorted(m.items(), key=lambda kv: (-kv[1], kv[0]))[:n])  # noqa: E731
    return {"packets": rows, "malformed_rows": malformed, "first_ts": first, "last_ts": last, "protocol_chains": top(chains, 50),
            "talkers": [{"src": k[0], "dst": k[1], "packets": v} for k, v in sorted(talkers.items(), key=lambda kv: (-kv[1], kv[0]))[:50]],
            "smb_protocols": smb, "first_frames": first_frames,
            "dns_names": top(dns, 100), "http_hosts": top(http, 100), "tls_sni": top(sni, 100), "truncated": rows > MAX_ROWS}
