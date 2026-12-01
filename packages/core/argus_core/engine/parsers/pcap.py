"""Offline libpcap / pcapng reader: capture metadata, flows and DNS queries. Decodes Ethernet (linktype 1) and raw IP (101) with IPv4/IPv6, TCP/UDP only.
Everything else is COUNTED as undecoded, not guessed. TLS/HTTP content is not decoded here (a limit the agent reports)."""
from __future__ import annotations

import socket
import struct
from typing import Optional

MAX_PACKETS = 200_000
MAX_FLOWS = 2_000
MAX_DNS = 2_000
PCAP_MAGICS = {b"\xd4\xc3\xb2\xa1": ("<", 1e-6), b"\xa1\xb2\xc3\xd4": (">", 1e-6), b"\x4d\x3c\xb2\xa1": ("<", 1e-9), b"\xa1\xb2\x3c\x4d": (">", 1e-9)}
PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"


def is_pcap(head: bytes) -> Optional[str]:
    if head[:4] in PCAP_MAGICS and len(head) >= 24:
        return "pcap"
    if head[:4] == PCAPNG_MAGIC and len(head) >= 12 and head[8:12] in (b"\x4d\x3c\x2b\x1a", b"\x1a\x2b\x3c\x4d"):
        return "pcapng"
    return None


def _dns_qname(payload: bytes) -> Optional[tuple]:
    if len(payload) < 17:
        return None
    flags, qd = struct.unpack(">H", payload[2:4])[0], struct.unpack(">H", payload[4:6])[0]
    if flags & 0x8000 or qd < 1:                                   # responses and empty questions are not queries
        return None
    i = 12
    labels: list = []
    while i < len(payload):
        n = payload[i]
        if n == 0:
            i += 1
            break
        if n & 0xC0 or i + 1 + n > len(payload) or len(labels) > 30:
            return None
        labels.append(payload[i + 1:i + 1 + n].decode("ascii", "replace"))
        i += 1 + n
    else:
        return None
    if i + 4 > len(payload) or not labels:
        return None
    return ".".join(labels)[:253], struct.unpack(">H", payload[i:i + 2])[0]


def _decode(pkt: bytes, linktype: int) -> Optional[dict]:
    if linktype == 1:
        if len(pkt) < 14:
            return None
        et = struct.unpack(">H", pkt[12:14])[0]
        off = 14
        if et == 0x8100 and len(pkt) >= 18:
            et, off = struct.unpack(">H", pkt[16:18])[0], 18
    elif linktype == 101:
        et, off = (0x0800 if pkt[:1] and pkt[0] >> 4 == 4 else 0x86DD if pkt[:1] and pkt[0] >> 4 == 6 else 0), 0
    else:
        return None
    if et == 0x0800 and len(pkt) >= off + 20:
        ihl = (pkt[off] & 15) * 4
        proto, src, dst = pkt[off + 9], socket.inet_ntop(socket.AF_INET, pkt[off + 12:off + 16]), socket.inet_ntop(socket.AF_INET, pkt[off + 16:off + 20])
        l4 = off + ihl
        if ihl < 20 or struct.unpack(">H", pkt[off + 6:off + 8])[0] & 0x1FFF:       # a non-first fragment has no L4 header
            return {"net": "ipv4", "proto": proto, "src": src, "dst": dst}
    elif et == 0x86DD and len(pkt) >= off + 40:
        proto, src, dst = pkt[off + 6], socket.inet_ntop(socket.AF_INET6, pkt[off + 8:off + 24]), socket.inet_ntop(socket.AF_INET6, pkt[off + 24:off + 40])
        l4 = off + 40
    else:
        return None
    out: dict = {"net": "ipv4" if et == 0x0800 else "ipv6", "proto": proto, "src": src, "dst": dst}
    if proto in (6, 17) and len(pkt) >= l4 + 8:
        out["sport"], out["dport"] = struct.unpack(">HH", pkt[l4:l4 + 4])
        if proto == 17:
            out["payload"] = pkt[l4 + 8:]
        elif len(pkt) >= l4 + 14:
            out["flags"] = pkt[l4 + 13]
            doff = (pkt[l4 + 12] >> 4) * 4
            if 20 <= doff <= len(pkt) - l4:
                out["payload"] = pkt[l4 + doff:l4 + doff + 2048]
    return out


HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"OPTIONS ", b"PATCH ")
MAX_HTTP = 500
MAX_TLS = 500
MAX_SCAN_PORTS = 5000
TLS_VERSIONS = {0x0301: "TLS1.0", 0x0302: "TLS1.1", 0x0303: "TLS1.2", 0x0304: "TLS1.3"}


def _http_request(payload: bytes) -> Optional[dict]:
    """First request line + Host + User-Agent of a request that starts in this packet. The query string is DROPPED and Authorization/Cookie headers are never read."""
    if not payload.startswith(HTTP_METHODS):
        return None
    head = payload.split(b"\r\n\r\n", 1)[0].decode("latin-1")
    lines = head.split("\r\n")
    parts = lines[0].split(" ")
    if len(parts) < 3 or not parts[2].startswith("HTTP/"):
        return None
    host = ua = None
    for ln in lines[1:40]:
        k, _, v = ln.partition(":")
        if k.lower() == "host":
            host = v.strip()[:253]
        elif k.lower() == "user-agent":
            ua = v.strip()[:200]
    return {"method": parts[0], "path": parts[1].split("?", 1)[0][:300], "host": host, "user_agent": ua, "had_query": "?" in parts[1]}


def _tls_client_hello(payload: bytes) -> Optional[dict]:
    """SNI and record version from a ClientHello contained in ONE packet (no TCP reassembly: a hello split across packets is not seen)."""
    if len(payload) < 48 or payload[0] != 0x16 or payload[1] != 3 or payload[5] != 1:
        return None
    try:
        i = 9 + 2 + 32
        i += 1 + payload[i]
        i += 2 + struct.unpack(">H", payload[i:i + 2])[0]
        i += 1 + payload[i]
        ext_end = i + 2 + struct.unpack(">H", payload[i:i + 2])[0]
        i += 2
        ext_end = min(ext_end, len(payload))
        sni = None
        while i + 4 <= ext_end:
            et, el = struct.unpack(">HH", payload[i:i + 4])
            if et == 0 and el >= 5:
                nl = struct.unpack(">H", payload[i + 7:i + 9])[0]
                sni = payload[i + 9:i + 9 + nl].decode("ascii", "replace")[:253]
                break
            i += 4 + el
    except (IndexError, struct.error):
        return None
    return {"sni": sni, "version": TLS_VERSIONS.get(struct.unpack(">H", payload[9:11])[0], "unknown")}


def _records_pcap(data: bytes, endian: str, scale: float, errors: list):
    snaplen, link = struct.unpack(endian + "I", data[16:20])[0], struct.unpack(endian + "I", data[20:24])[0]
    yield ("hdr", {"linktype": link & 0x0FFFFFFF, "snaplen": snaplen, "ts_resolution": "nanosecond" if scale == 1e-9 else "microsecond"})
    i = 24
    while i + 16 <= len(data):
        sec, frac, incl, orig = struct.unpack(endian + "IIII", data[i:i + 16])
        if incl > 262144 or i + 16 + incl > len(data):
            errors.append(f"truncated or implausible packet record at byte {i}")
            return
        yield ("pkt", sec + frac * scale, data[i + 16:i + 16 + incl], orig)
        i += 16 + incl
    if i < len(data):
        errors.append(f"{len(data) - i} trailing byte(s) after the last complete record")


def _records_pcapng(data: bytes, errors: list):
    endian = "<" if data[8:12] == b"\x4d\x3c\x2b\x1a" else ">"
    ifs: list = []
    i = 0
    while i + 12 <= len(data):
        btype, blen = struct.unpack(endian + "II", data[i:i + 8])
        if blen < 12 or blen % 4 or i + blen > len(data):
            errors.append(f"malformed block length at byte {i}")
            return
        body = data[i + 8:i + blen - 4]
        if btype == 1 and len(body) >= 8:                                  # Interface Description Block
            link, = struct.unpack(endian + "H", body[:2])
            scale, o = 1e-6, 8                                             # default if_tsresol is microseconds
            while o + 4 <= len(body):
                code, ln = struct.unpack(endian + "HH", body[o:o + 4])
                if code == 0:
                    break
                if code == 9 and ln >= 1 and o + 4 < len(body):
                    v = body[o + 4]
                    scale = (2.0 ** -(v & 0x7F)) if v & 0x80 else (10.0 ** -(v & 0x7F))
                    break
                o += 4 + ((ln + 3) & ~3)
            ifs.append((link, scale))
            yield ("hdr", {"linktype": link, "snaplen": 0, "ts_resolution": "pcapng"})
        elif btype == 6 and len(body) >= 20 and ifs:                       # Enhanced Packet Block
            idx, hi, lo, cap, orig = struct.unpack(endian + "IIIII", body[:20])
            if idx >= len(ifs) or 20 + cap > len(body):
                errors.append(f"bad enhanced packet block at byte {i}")
                return
            link, scale = ifs[idx]
            yield ("pkt", ((hi << 32) | lo) * scale, body[20:20 + cap], orig, link)
        i += blen


def parse(data: bytes, *, max_packets: int = MAX_PACKETS) -> dict:
    kind = is_pcap(data[:24])
    if not kind:
        raise ValueError("not a pcap or pcapng capture")
    errors: list = []
    meta = {"format": kind, "linktype": None, "snaplen": None, "ts_resolution": None}
    packets = undecoded = 0
    first = last = None
    flows: dict = {}
    dns: list = []
    http: list = []
    tls: list = []
    syn_ports: dict = {}
    protos: dict = {}
    truncated = False
    it = _records_pcap(data, *PCAP_MAGICS[data[:4]], errors) if kind == "pcap" else _records_pcapng(data, errors)
    link = 1
    for rec in it:
        if rec[0] == "hdr":
            if meta["linktype"] is None:
                meta.update(rec[1])
            link = rec[1]["linktype"]
            continue
        ts, pkt = rec[1], rec[2]
        if len(rec) == 5:
            link = rec[4]
        if packets >= max_packets:
            truncated = True
            break
        packets += 1
        first = ts if first is None else min(first, ts)
        last = ts if last is None else max(last, ts)
        d: Optional[dict] = _decode(pkt, link)
        if d is None or "sport" not in d:
            if d is None:
                undecoded += 1
            name = "other_ip" if d else "undecoded"
            protos[name] = protos.get(name, 0) + 1
            continue
        pname = "tcp" if d["proto"] == 6 else "udp"
        protos[pname] = protos.get(pname, 0) + 1
        key = (pname, d["src"], d["sport"], d["dst"], d["dport"])
        f = flows.get(key)
        if f is None and len(flows) < MAX_FLOWS:
            f = flows[key] = {"proto": pname, "src": d["src"], "sport": d["sport"], "dst": d["dst"], "dport": d["dport"], "packets": 0, "bytes": 0,
                              "first_ts": ts, "last_ts": ts}
        if f is not None:
            f["packets"] += 1
            f["bytes"] += len(pkt)
            f["last_ts"] = max(f["last_ts"], ts)
        if pname == "tcp":
            fl = d.get("flags", 0)
            if fl & 0x12 == 0x02:                                                  # SYN without ACK: a connection attempt
                ports = syn_ports.setdefault((d["src"], d["dst"]), set())
                if len(ports) < MAX_SCAN_PORTS:
                    ports.add(d["dport"])
            pl = d.get("payload", b"")
            if pl:
                h = _http_request(pl) if len(http) < MAX_HTTP else None
                if h:
                    http.append({"ts": ts, "src": d["src"], "dst": d["dst"], "dport": d["dport"], **h})
                elif len(tls) < MAX_TLS:
                    t = _tls_client_hello(pl)
                    if t:
                        tls.append({"ts": ts, "src": d["src"], "dst": d["dst"], "dport": d["dport"], **t})
        if pname == "udp" and d["dport"] == 53 and len(dns) < MAX_DNS:
            q = _dns_qname(d.get("payload", b""))
            if q:
                dns.append({"ts": ts, "src": d["src"], "server": d["dst"], "qname": q[0], "qtype": q[1]})
    return {**meta, "packets": packets, "undecoded": undecoded, "first_ts": first, "last_ts": last, "protocols": protos, "truncated": truncated,
            "flows": sorted(flows.values(), key=lambda x: (x["first_ts"], x["src"], x["sport"])), "dns": dns, "errors": errors, "http": http, "tls": tls,
            "syn_scan": sorted(({"src": k[0], "dst": k[1], "distinct_ports": len(v), "sample_ports": sorted(v)[:20]} for k, v in syn_ports.items() if len(v) >= 5), key=lambda x: -x["distinct_ports"])[:50],
            "flows_truncated": len(flows) >= MAX_FLOWS}
