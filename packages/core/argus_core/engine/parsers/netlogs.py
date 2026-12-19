"""Exported network-device and network-service logs: recognition by content and normalisation into one event shape. PURE: bytes in, dicts out.

Sources (each recognised per LINE from its own documented layout, never from a file name):
  zeek_dns / zeek_http / zeek_conn   Zeek logs, TSV with '#fields' header or JSON lines
  bind_query                         BIND 9 query log ('client ... query: NAME CLASS TYPE')
  squid                              Squid native access.log
  netfilter                          Linux netfilter/iptables LOG lines (IN= OUT= SRC= DST= PROTO=)
  cisco_asa                          Cisco ASA syslog: deny/permit/built connection messages and AnyConnect/AAA authentication messages
  fortigate                          FortiGate key=value logs: type=traffic, type=utm subtype=webfilter, type=event subtype=vpn
  openvpn                            OpenVPN server log (authentication results per client address)
  windows_firewall                   Windows Defender Firewall log (pfirewall.log: '#Software: Microsoft Windows Firewall' and a '#Fields:' header)

Every event has a category: dns, proxy, firewall or vpn. Lines that match no supported layout are COUNTED, never interpreted. Times:
  epoch (Zeek, Squid)               UTC by definition                         time_zone 'utc'
  ISO-8601 with an offset, FortiGate tz=                                    'offset'
  any layout without a zone          kept as written, NOT placed on a UTC timeline    'none'
  BSD syslog 'Mon dd HH:MM:SS'       has no year either                       'none' and time None
  Windows Firewall ('#Time Format: Local')  local clock as written              'none'
`t` is a number of seconds used only to ORDER events of one log against each other (intervals, 'after'); it is never shown as a time.
URLs are kept without their query strings. Nothing is resolved, looked up or contacted."""
from __future__ import annotations

import ipaddress
import json
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

MAX_LINES = 1_000_000
SOURCES = ("zeek_dns", "zeek_http", "zeek_conn", "bind_query", "squid", "netfilter", "cisco_asa", "fortigate", "openvpn", "windows_firewall", "ids_fast", "suricata_eve", "wazuh_suricata")
CATEGORY = {"zeek_dns": "dns", "bind_query": "dns", "zeek_http": "proxy", "squid": "proxy", "zeek_conn": "firewall", "netfilter": "firewall",
            "cisco_asa": "firewall", "fortigate": "firewall", "openvpn": "vpn", "windows_firewall": "firewall", "ids_fast": "ids", "suricata_eve": "ids", "wazuh_suricata": "ids"}
_MON = {m: i for i, m in enumerate(("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"), 1)}

# ---- time ---------------------------------------------------------------------------------------------------------------------------------
_T_ISO = re.compile(r"^(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2})(\.\d{1,9})?(Z|[+-]\d{2}:?\d{2})?")
_T_BSD = re.compile(r"^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})")
_T_ASA = re.compile(r"^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{4})\s+(\d{2}):(\d{2}):(\d{2})")
_T_BIND = re.compile(r"^(\d{2})-([A-Z][a-z]{2})-(\d{4})\s+(\d{2}):(\d{2}):(\d{2})(\.\d+)?")
_T_OVPN = re.compile(r"^[A-Z][a-z]{2}\s+([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})\s+(\d{4})")


def _epoch(v: Any) -> dict:
    try:
        f = float(v)
    except (TypeError, ValueError):
        return _none()
    if not 0 < f < 4102444800:
        return _none()
    d = datetime.fromtimestamp(f, tz=timezone.utc)
    return {"time": d.isoformat().replace("+00:00", "Z"), "time_zone": "utc", "t": f}


def _none(t: Optional[float] = None, time: Optional[str] = None) -> dict:
    return {"time": time, "time_zone": "none", "t": t}


def _naive(y, mo, d, h, mi, s, frac="") -> dict:
    try:
        dt = datetime(int(y), int(mo), int(d), int(h), int(mi), int(s))
    except ValueError:
        return _none()
    return _none(dt.replace(tzinfo=timezone.utc).timestamp() + (float(frac) if frac else 0.0), dt.isoformat() + (frac[:7] if frac else ""))


def lead_time(s: str) -> tuple:
    """(time dict, rest of the line) for a line that starts with a supported timestamp, else (none, s)."""
    m = _T_ISO.match(s)
    if m:
        frac = (m.group(3) or "")[:7]
        if m.group(4):
            try:
                dt = datetime.fromisoformat(f"{m.group(1)}T{m.group(2)}{frac}{m.group(4).replace('Z', '+00:00')}")
                return {"time": dt.isoformat(), "time_zone": "utc" if dt.utcoffset() == timedelta(0) else "offset", "t": dt.timestamp()}, s[m.end():]
            except ValueError:
                return _none(), s[m.end():]
        y, mo, d = m.group(1).split("-")
        h, mi, sec = m.group(2).split(":")
        return _naive(y, mo, d, h, mi, sec, frac), s[m.end():]
    m = _T_ASA.match(s)
    if m and m.group(1) in _MON:
        return _naive(m.group(3), _MON[m.group(1)], m.group(2), m.group(4), m.group(5), m.group(6)), s[m.end():]
    m = _T_OVPN.match(s)
    if m and m.group(1) in _MON:
        return _naive(m.group(6), _MON[m.group(1)], m.group(2), m.group(3), m.group(4), m.group(5)), s[m.end():]
    m = _T_BIND.match(s)
    if m and m.group(2) in _MON:
        return _naive(m.group(3), _MON[m.group(2)], m.group(1), m.group(4), m.group(5), m.group(6), m.group(7) or ""), s[m.end():]
    m = _T_BSD.match(s)
    if m and m.group(1) in _MON:
        try:
            dt = datetime(2000, _MON[m.group(1)], int(m.group(2)), int(m.group(3)), int(m.group(4)), int(m.group(5)), tzinfo=timezone.utc)
        except ValueError:
            return _none(), s[m.end():]
        return _none(dt.timestamp()), s[m.end():]                      # no year and no zone: ordering only
    return _none(), s


# ---- helpers --------------------------------------------------------------------------------------------------------------------------------
def _ip(v: Any) -> str:
    s = str(v or "").strip().strip("[]")
    try:
        return str(ipaddress.ip_address(s))
    except ValueError:
        return ""


def _int(v: Any) -> Optional[int]:
    try:
        i = int(str(v).strip())
    except (TypeError, ValueError):
        return None
    return i if 0 <= i < 2 ** 63 else None


_INTERNAL = tuple(ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
                                                      "0.0.0.0/8", "224.0.0.0/4", "240.0.0.0/4", "::1/128", "::/128", "fc00::/7", "fe80::/10", "ff00::/8"))


def is_public(ip: str) -> bool:
    """External = any address outside the private, shared (CGNAT), loopback, link-local, multicast and reserved ranges. Documentation ranges
    (RFC 5737/3849) count as external, as they would in a real log they cannot appear in otherwise."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if getattr(a, "ipv4_mapped", None):
        a = a.ipv4_mapped
    return not any(a.version == n.version and a in n for n in _INTERNAL)


def _strip_url(u: str) -> str:
    return u.split("?", 1)[0].split("#", 1)[0][:300]


def _host_of(url: str) -> str:
    u = url
    if "://" in u:
        u = u.split("://", 1)[1]
    h = u.split("/", 1)[0].rsplit("@", 1)[-1]
    if h.startswith("["):
        return h[1:h.find("]")].lower() if "]" in h else ""
    return h.split(":", 1)[0].lower()[:253]


def _ev(source: str, line: int, tm: dict, **kw) -> dict:
    e = {"record": line, "source": source, "category": CATEGORY[source], "time": tm["time"], "time_zone": tm["time_zone"], "t": tm["t"],
         "src_ip": "", "src_port": None, "dst_ip": "", "dst_port": None, "proto": "", "action": "unknown", "outcome": "unknown", "user": "",
         "query": "", "qtype": "", "rcode": "", "host": "", "url": "", "method": "", "status": None, "bytes_out": None, "bytes_in": None,
         "assigned_ip": "", "detail": ""}
    e.update({k: v for k, v in kw.items() if v is not None or k in ("src_port", "dst_port", "status", "bytes_out", "bytes_in")})
    return e


# ---- Zeek -----------------------------------------------------------------------------------------------------------------------------------
_ZEEK_FIELDS = {"dns": ("query", "id.orig_h"), "http": ("method", "host", "id.orig_h"), "conn": ("proto", "conn_state", "id.orig_h")}
_CONN_FAIL = ("S0", "REJ", "RSTOS0", "RSTRH", "SH", "SHR", "OTH")


def _zeek_path(rec: dict) -> Optional[str]:
    if "query" in rec and ("qtype_name" in rec or "rcode_name" in rec):
        return "dns"
    if "method" in rec and "host" in rec and "uri" in rec:
        return "http"
    if "conn_state" in rec and "proto" in rec:
        return "conn"
    return None


def _zeek(path: str, rec: dict, line: int) -> Optional[dict]:
    g = lambda k: (None if rec.get(k) in (None, "-", "(empty)", "") else rec.get(k))      # noqa: E731
    tm = _epoch(g("ts")) if not isinstance(g("ts"), str) or re.match(r"^\d+(\.\d+)?$", str(g("ts"))) else lead_time(str(g("ts")))[0]
    base = dict(src_ip=_ip(g("id.orig_h")), src_port=_int(g("id.orig_p")), dst_ip=_ip(g("id.resp_h")), dst_port=_int(g("id.resp_p")))
    if path == "dns":
        return _ev("zeek_dns", line, tm, **base, proto=str(g("proto") or ""), query=str(g("query") or "")[:253].lower(), qtype=str(g("qtype_name") or "")[:16],
                   rcode=str(g("rcode_name") or "")[:16])
    if path == "http":
        host = str(g("host") or "")[:253].lower().split(":", 1)[0]
        uri = str(g("uri") or "")
        return _ev("zeek_http", line, tm, **base, proto="tcp", host=host, url=_strip_url(f"http://{host}{uri}" if uri.startswith("/") else uri),
                   method=str(g("method") or "")[:16], status=_int(g("status_code")), bytes_out=_int(g("request_body_len")), bytes_in=_int(g("response_body_len")),
                   action="allow")
    st = str(g("conn_state") or "")
    return _ev("zeek_conn", line, tm, **base, proto=str(g("proto") or "")[:8], bytes_out=_int(g("orig_bytes")), bytes_in=_int(g("resp_bytes")),
               action="failed" if st in _CONN_FAIL else "allow", detail=f"conn_state {st}" if st else "")


# ---- text layouts ---------------------------------------------------------------------------------------------------------------------------
_SQUID = re.compile(r"^(\d{9,10}\.\d{1,3})\s+(\d+)\s+(\S+)\s+([A-Z_]+)/(\d{3})\s+(\d+)\s+([A-Z]+)\s+(\S+)\s+(\S+)\s+([A-Z_]+)/(\S+)\s+(\S+)")
_BIND = re.compile(r"client (?:@0x[0-9a-fA-F]+ )?([0-9a-fA-F.:]+)#(\d+)(?: \([^)]*\))?: (?:view \S+: )?query: (\S+) (\S+) (\S+)")
_NF = re.compile(r"\bIN=(\S*) OUT=(\S*) .*?\bSRC=(\S+) DST=(\S+) .*?\bPROTO=(\S+)(?: SPT=(\d+) DPT=(\d+))?")
_ASA = re.compile(r"%(?:ASA|FTD)-\d-(\d{6}):\s*(.*)")
_KV = re.compile(r'(\w+)=("([^"]*)"|\S+)')
_OVPN = re.compile(r"^\s*(?:(\S+?)/)?((?:\d{1,3}\.){3}\d{1,3}|\[?[0-9a-fA-F:]+\]?):(\d+)\s+(.*)$")
_OVPN_TOKENS = ("TLS", "VERIFY", "MULTI", "PUSH", "peer info", "AUTH", "Initialization Sequence", "SIGTERM", "Connection reset", "PLUGIN")


def _squid(m, line: int) -> dict:
    url = m.group(8)
    host = _host_of(url if "://" in url or m.group(7) != "CONNECT" else "x://" + url)
    code = m.group(4)
    return _ev("squid", line, _epoch(m.group(1)), src_ip=_ip(m.group(3)), proto="tcp", host=host, url=_strip_url(url), method=m.group(7),
               status=_int(m.group(5)), bytes_in=_int(m.group(6)), user="" if m.group(9) == "-" else m.group(9)[:120],
               dst_ip=_ip(m.group(11)), action="deny" if "DENIED" in code else "allow", detail=code)


def _bind(m, line: int, tm: dict) -> dict:
    return _ev("bind_query", line, tm, src_ip=_ip(m.group(1)), src_port=_int(m.group(2)), query=m.group(3).lower().rstrip(".")[:253], qtype=m.group(5)[:16])


def _netfilter(m, line: int, tm: dict, rest: str) -> dict:
    prefix = rest[:rest.find("IN=")].upper()
    act = "deny" if any(k in prefix for k in ("DROP", "REJECT", "DENY", "BLOCK")) else "allow" if any(k in prefix for k in ("ACCEPT", "ALLOW", "PASS")) else "unknown"
    return _ev("netfilter", line, tm, src_ip=_ip(m.group(3)), dst_ip=_ip(m.group(4)), proto=m.group(5).lower()[:8], src_port=_int(m.group(6)),
               dst_port=_int(m.group(7)), action=act, detail=("in " + m.group(1)) if m.group(1) else ("out " + m.group(2)))


_ASA_DENY = (re.compile(r"Deny (\w+) src \S+?:([0-9a-fA-F.:]+)/(\d+) dst \S+?:([0-9a-fA-F.:]+)/(\d+)"),
             re.compile(r"Deny (\w+) \(no connection\) from ([0-9a-fA-F.:]+)/(\d+) to ([0-9a-fA-F.:]+)/(\d+)", re.I),
             re.compile(r"Inbound (\w+) connection denied from ([0-9a-fA-F.:]+)/(\d+) to ([0-9a-fA-F.:]+)/(\d+)"))
_ASA_ACL = re.compile(r"access-list \S+ (permitted|denied|est-allowed) (\w+) \S+?/([0-9a-fA-F.:]+)\((\d+)\) -> \S+?/([0-9a-fA-F.:]+)\((\d+)\)")
_ASA_BUILT = re.compile(r"Built (inbound|outbound) (\w+) connection \d+ for \S+?:([0-9a-fA-F.:]+)/(\d+) \(.*?\) to \S+?:([0-9a-fA-F.:]+)/(\d+)")
_ASA_USER = re.compile(r"Group <([^>]*)> User <([^>]*)> IP <([^>]*)>")
_ASA_AAA = re.compile(r"user = ([^:]+?)\s*(?::|$).*?(?:user IP = ([0-9a-fA-F.:]+))?\s*$")


def _asa(m, line: int, tm: dict) -> Optional[dict]:
    mid, msg = m.group(1), m.group(2)
    for rx in _ASA_DENY:
        x = rx.search(msg)
        if x:
            return _ev("cisco_asa", line, tm, proto=x.group(1).lower(), src_ip=_ip(x.group(2)), src_port=_int(x.group(3)), dst_ip=_ip(x.group(4)),
                       dst_port=_int(x.group(5)), action="deny", detail=f"ASA {mid}")
    x = _ASA_ACL.search(msg)
    if x:
        return _ev("cisco_asa", line, tm, proto=x.group(2).lower(), src_ip=_ip(x.group(3)), src_port=_int(x.group(4)), dst_ip=_ip(x.group(5)),
                   dst_port=_int(x.group(6)), action="deny" if x.group(1) == "denied" else "allow", detail=f"ASA {mid}")
    x = _ASA_BUILT.search(msg)
    if x:
        a, b = (x.group(3), x.group(4)), (x.group(5), x.group(6))
        src, dst = (b, a) if x.group(1) == "outbound" else (a, b)              # 'Built outbound ... for outside:DST to inside:SRC'
        return _ev("cisco_asa", line, tm, proto=x.group(2).lower(), src_ip=_ip(src[0]), src_port=_int(src[1]), dst_ip=_ip(dst[0]), dst_port=_int(dst[1]),
                   action="allow", detail=f"ASA {mid} {x.group(1)}")
    vpn_ok = {"113039": "AnyConnect session started", "722051": "address assigned", "716001": "WebVPN session started", "113004": "AAA authentication successful"}
    vpn_bad = {"113005": "AAA authentication rejected", "113015": "AAA authentication rejected (local)", "716039": "authentication rejected",
               "113021": "AAA authentication failed"}
    if mid in vpn_ok or mid in vpn_bad:
        u = _ASA_USER.search(msg)
        user, ip = (u.group(2), u.group(3)) if u else ("", "")
        if not u:
            a = _ASA_AAA.search(msg)
            if a:
                user, ip = a.group(1), a.group(2) or ""
        assigned = re.search(r"IPv[46] Address <([^>]+)> assigned", msg)
        e = _ev("cisco_asa", line, tm, user=user.strip()[:120], src_ip=_ip(ip), outcome="success" if mid in vpn_ok else "failure",
                assigned_ip=_ip(assigned.group(1)) if assigned else "", detail=f"ASA {mid}: {(vpn_ok | vpn_bad)[mid]}")
        e["category"] = "vpn"
        return e
    return None


def _forti(kv: dict, line: int) -> Optional[dict]:
    tz = kv.get("tz", "")
    tm = {"time": None, "time_zone": "none", "t": None}
    if kv.get("date") and kv.get("time"):
        z = tz if re.match(r"^[+-]\d{4}$", tz) else ""
        tm, _ = lead_time(f"{kv['date']}T{kv['time']}{z}")
    typ, sub, act = kv.get("type", ""), kv.get("subtype", ""), kv.get("action", "")
    base = dict(src_ip=_ip(kv.get("srcip")), src_port=_int(kv.get("srcport")), dst_ip=_ip(kv.get("dstip")), dst_port=_int(kv.get("dstport")))
    if typ == "traffic":
        proto = {"6": "tcp", "17": "udp", "1": "icmp"}.get(kv.get("proto", ""), kv.get("proto", ""))
        return _ev("fortigate", line, tm, **base, proto=proto[:8], action="deny" if act in ("deny", "block", "blocked") else "allow" if act else "unknown",
                   bytes_out=_int(kv.get("sentbyte")), bytes_in=_int(kv.get("rcvdbyte")), user=kv.get("user", "")[:120], detail=f"traffic {act}")
    if typ == "utm" and sub == "webfilter":
        host = kv.get("hostname", "").lower()[:253]
        e = _ev("fortigate", line, tm, **base, proto="tcp", host=host, url=_strip_url("http://" + host + kv.get("url", "")) if host else "",
                action="deny" if act in ("blocked", "block", "deny") else "allow", user=kv.get("user", "")[:120], detail=f"webfilter {act}")
        e["category"] = "proxy"
        return e
    if typ == "event" and sub == "vpn":
        okk = act in ("tunnel-up", "ssl-login", "ssl-new-con", "ssl-web-login")
        bad = act in ("ssl-login-fail", "ssl-web-login-fail", "negotiate-error") or kv.get("status") == "failure"
        if not (okk or bad):
            return None
        e = _ev("fortigate", line, tm, user=kv.get("user", "").strip('"')[:120], src_ip=_ip(kv.get("remip")), outcome="failure" if bad else "success",
                assigned_ip=_ip(kv.get("tunnelip")), detail=f"vpn {act}" + (f" ({kv.get('reason')})" if kv.get("reason") else ""))
        e["category"] = "vpn"
        return e
    return None


_OV_OK = re.compile(r"authentication succeeded for username '([^']*)'")
_OV_BAD = (re.compile(r"Auth Username/Password verification failed for peer"), re.compile(r"user '([^']*)' failed to authenticate"),
           re.compile(r"\bAUTH_FAILED\b"), re.compile(r"PLUGIN_AUTH_USER_PASS_VERIFY status=1"))
_OV_LEARN = re.compile(r"MULTI(?:_sva)?: (?:Learn|pool returned IPv4)[:=] ?((?:\d{1,3}\.){3}\d{1,3})")


def _openvpn(m, line: int, tm: dict) -> Optional[dict]:
    cn, ip, msg = m.group(1) or "", m.group(2), m.group(4)
    x = _OV_OK.search(msg)
    if x:
        return _ev("openvpn", line, tm, user=x.group(1)[:120], src_ip=_ip(ip), src_port=_int(m.group(3)), outcome="success", detail="authentication succeeded")
    for rx in _OV_BAD:
        y = rx.search(msg)
        if y:
            user = y.group(1) if y.groups() else ("" if cn in ("", "UNDEF") else cn)
            return _ev("openvpn", line, tm, user=user[:120], src_ip=_ip(ip), src_port=_int(m.group(3)), outcome="failure", detail="authentication failed")
    return None


# ---- detection ------------------------------------------------------------------------------------------------------------------------------
_WFW_ACT = {"DROP": "deny", "ALLOW": "allow", "OPEN": "allow", "OPEN-INBOUND": "allow"}   # CLOSE and INFO-EVENTS-LOST are not connections


def _wfw(row: dict, line: int) -> Optional[dict]:
    """One pfirewall.log record. INFO-EVENTS-LOST and other non-connection actions are ignored (None)."""
    act = _WFW_ACT.get(row.get("action", "").upper())
    d, t = row.get("date", ""), row.get("time", "")
    if act is None or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", d) or not re.fullmatch(r"\d{2}:\d{2}:\d{2}", t):
        return None
    tm = _naive(d[:4], d[5:7], d[8:10], t[:2], t[3:5], t[6:8])
    path = row.get("path", "").upper()
    return _ev("windows_firewall", line, tm, src_ip=_ip(row.get("src-ip")), dst_ip=_ip(row.get("dst-ip")), proto=row.get("protocol", "").lower()[:8],
               src_port=_int(row.get("src-port")), dst_port=_int(row.get("dst-port")), action=act,
               detail={"RECEIVE": "in", "SEND": "out", "FORWARD": "forward"}.get(path, path.lower()[:16]))


def _wfw_header(lines: list) -> bool:
    return any(ln.startswith("#Software: Microsoft Windows Firewall") for ln in lines[:10]) and \
        any(ln.startswith("#Fields:") and "src-ip" in ln and "dst-ip" in ln and "action" in ln for ln in lines[:10])


# ---- Snort / Suricata fast alert log ---------------------------------------------------------------------------------------------------------
_IDS = re.compile(r"^(?P<ts>\d{2}/\d{2}(?:/\d{2}|/\d{4})?-\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?)\s{1,4}\[\*\*\]\s{1,4}\[(?P<sid>\d{1,10}:\d{1,10}:\d{1,10})\]\s{1,4}"
                  r"(?P<msg>[^\n]{1,512}?)\s{1,4}\[\*\*\](?:\s{1,4}\[Classification:\s{0,4}(?P<cls>[^\]\n]{0,256})\])?(?:\s{1,4}\[Priority:\s{0,4}(?P<pri>\d{1,3})\])?"
                  r"\s{1,4}\{(?P<proto>[^}\n]{1,32})\}\s{1,4}(?P<src>[0-9A-Fa-f.:]{2,64})\s{1,4}->\s{1,4}(?P<dst>[0-9A-Fa-f.:]{2,64})\s*$")


def _ids_addr(a: str) -> tuple:
    """'1.2.3.4:80' / '1.2.3.4' / IPv6 with an optional ':port' appended (Snort prints full eight-group IPv6 addresses)."""
    if a.count(":") == 1:
        ip, port = a.split(":")
        return _ip(ip), _int(port)
    if a.count(":") == 0:
        return _ip(a), None
    try:
        return str(ipaddress.ip_address(a)), None
    except ValueError:
        ip, _, port = a.rpartition(":")
        try:
            return str(ipaddress.ip_address(ip)), _int(port)
        except ValueError:
            return "", None


def _ids_time(ts: str) -> dict:
    d, t = ts.split("-", 1)
    p = d.split("/")
    h, mi, rest = t.split(":")
    sec, _, frac = rest.partition(".")
    frac = ("." + frac) if frac else ""
    if len(p) == 3 and len(p[2]) == 4:                          # MM/DD/YYYY (Suricata)
        return _naive(p[2], p[0], p[1], h, mi, sec, frac)
    if len(p) == 3:                                              # YY/MM/DD (Snort -y)
        return _naive(2000 + int(p[0]), p[1], p[2], h, mi, sec, frac)
    return _none()                                               # MM/DD without a year (Snort default): kept as text only


def _eve(record: dict, line: int) -> Optional[dict]:
    """Suricata EVE alert, direct or nested in a Wazuh JSON alert. Ignore packet, payload and extra fields."""
    source = "suricata_eve"
    if isinstance(record.get("data"), dict) and isinstance(record.get("rule"), dict) and isinstance(record.get("agent"), dict):
        record, source = record["data"], "wazuh_suricata"
    alert = record.get("alert")
    if record.get("event_type") != "alert" or not isinstance(alert, dict):
        return None
    stamp = record.get("timestamp")
    if not isinstance(stamp, str) or not _T_ISO.fullmatch(stamp):
        return None
    tm, _ = lead_time(stamp)
    if tm["t"] is None:
        return None
    def number(value, maximum):
        if type(value) not in (int, str) or not re.fullmatch("[0-9]{1,10}", str(value)):
            return None
        n = int(value)
        return n if n <= maximum else None

    ids = [number(alert.get(k), 4294967295) for k in ("gid", "signature_id", "rev")]
    priority = number(alert.get("severity"), 255)
    if None in ids or not ids[1] or not priority:
        return None
    ips, ports = [], []
    for side in ("src", "dest"):
        addr = record.get(side + "_ip")
        if not isinstance(addr, str) or "%" in addr or not _ip(addr):
            return None
        ips.append(_ip(addr))
        value = record.get(side + "_port")
        port = number(value, 65535)
        if value is not None and port is None:
            return None
        ports.append(port)
    msg, category, proto = alert.get("signature"), alert.get("category", ""), record.get("proto")
    if not all(isinstance(s, str) and s.isprintable() for s in (msg, proto)) or not msg.strip() or not proto.strip():
        return None
    if not isinstance(category, str) or (category and not category.isprintable()):
        return None
    return _ev(source, line, tm, src_ip=ips[0], src_port=ports[0], dst_ip=ips[1], dst_port=ports[1],
               proto=proto.lower()[:16], action="alert", detail=msg[:400], signature_id=":".join(map(str, ids)),
               signature=msg[:400], classification=category[:200], priority=priority, time_text=stamp)


def _ids(m, line: int) -> dict:
    src, sport = _ids_addr(m.group("src"))
    dst, dport = _ids_addr(m.group("dst"))
    pri = _int(m.group("pri"))
    msg = m.group("msg").strip().strip('"')[:400]
    return _ev("ids_fast", line, _ids_time(m.group("ts")), src_ip=src, src_port=sport, dst_ip=dst, dst_port=dport, proto=m.group("proto").strip().lower()[:16],
               action="alert", detail=msg, signature_id=m.group("sid"), signature=msg, classification=(m.group("cls") or "").strip()[:200],
               priority=pri, time_text=m.group("ts"))


def _line_kind(s: str) -> Optional[str]:
    if _IDS.match(s):
        return "ids_fast"
    if _SQUID.match(s):
        return "squid"
    tm, rest = lead_time(s)
    if _ASA.search(rest):
        return "cisco_asa"
    if "date=" in s and "time=" in s and re.search(r'\btype="?(traffic|utm|event)"?', s) and re.search(r'\bdevname=|\bdevid=|\blogid=', s):
        return "fortigate"
    if _NF.search(rest):
        return "netfilter"
    if _BIND.search(rest):
        return "bind_query"
    if tm["t"] is not None:
        o = _OVPN.match(rest)
        if o and any(k in o.group(4) for k in _OVPN_TOKENS):
            return "openvpn"
    return None


def detect(head: bytes) -> Optional[tuple]:
    """(evidence_type, signature, detail) when the head is a supported network log, else None."""
    h = head.lstrip(b"\xef\xbb\xbf")
    if not h or b"\x00" in h[:1024]:
        return None
    text = h.decode("utf-8", errors="replace")
    lines = text.replace("\r\n", "\n").split("\n")
    if len(lines) > 1:
        lines = lines[:-1]
    if text.startswith("#separator"):
        path = next((ln.split("\t", 1)[1].strip() for ln in lines if ln.startswith("#path\t")), "")
        fields = next((ln.split("\t")[1:] for ln in lines if ln.startswith("#fields\t")), [])
        if path in _ZEEK_FIELDS and all(f in fields for f in _ZEEK_FIELDS[path]):
            return "network_log", f"netlog_zeek_{path}", f"Zeek {path}.log TSV header (#path {path}, #fields)"
        return None
    if _wfw_header(lines):
        return "network_log", "netlog_windows_firewall", "Windows Firewall log header ('#Software: Microsoft Windows Firewall' and '#Fields:' with action/src-ip/dst-ip)"
    if text[:1] == "{":
        kinds = []
        for ln in lines[:20]:
            try:
                rec = json.loads(ln)
            except (ValueError, RecursionError):
                continue
            if isinstance(rec, dict) and (eve := _eve(rec, 1)):
                return "network_log", "netlog_" + eve["source"], "Suricata EVE alert with signature, sensor time and flow endpoints"
            if isinstance(rec, dict) and "ts" in rec and "uid" in rec and _zeek_path(rec):
                kinds.append(_zeek_path(rec))
        if kinds:
            k = max(set(kinds), key=kinds.count)
            return "network_log", f"netlog_zeek_{k}", f"Zeek {k}.log JSON lines (ts, uid and {k} keys)"
        return None
    counts: dict = {}
    for ln in lines[:40]:
        k = _line_kind(ln)
        if k:
            counts[k] = counts.get(k, 0) + 1
    if not counts:
        return None
    k = max(sorted(counts), key=lambda x: counts[x])
    if counts[k] >= 2:
        return "network_log", f"netlog_{k}", f"{counts[k]} line(s) in the first bytes in the {k} layout"
    return None


# ---- parse --------------------------------------------------------------------------------------------------------------------------------
def parse(data: bytes) -> dict:
    text = data.decode("utf-8", errors="replace").lstrip("\ufeff")
    lines = text.replace("\r\n", "\n").split("\n")
    truncated = len(lines) > MAX_LINES
    events, unrec, ignored, by_source = [], 0, 0, {}
    zfields: Optional[list] = None
    wfields: Optional[list] = None
    wfw = _wfw_header(lines)
    zpath = ""
    sep = "\t"
    for n, ln in enumerate(lines[:MAX_LINES], 1):
        if not ln.strip():
            continue
        if ln.startswith("#"):
            if ln.startswith("#separator"):
                v = ln.split(" ", 1)[1].strip() if " " in ln else "\\x09"
                sep = bytes(v, "ascii", "ignore").decode("unicode_escape") if v.startswith("\\x") else v
            elif ln.startswith("#path"):
                zpath = ln.split(sep, 1)[1].strip() if sep in ln else ""
            elif ln.startswith("#Fields:") and wfw:
                wfields = ln[8:].split()
            elif ln.startswith("#fields"):
                zfields = ln.split(sep)[1:]
            continue
        e = None
        recognised = False
        if wfields is not None:
            v = ln.strip().split(" ")
            if len(v) == len(wfields):
                recognised = True
                e = _wfw(dict(zip(wfields, v)), n)
        elif zfields is not None and zpath:
            recognised = True
            if zpath in _ZEEK_FIELDS:
                e = _zeek(zpath, dict(zip(zfields, ln.split(sep))), n)
        elif ln[:1] == "{":
            try:
                rec = json.loads(ln)
            except (ValueError, RecursionError):
                rec = None
            if isinstance(rec, dict) and (eve := _eve(rec, n)):
                recognised, e = True, eve
            elif isinstance(rec, dict) and "ts" in rec and _zeek_path(rec):
                recognised = True
                e = _zeek(_zeek_path(rec), rec, n)
        else:
            m = _SQUID.match(ln)
            i = _IDS.match(ln) if not m else None
            if i:
                recognised, e = True, _ids(i, n)
            elif m:
                recognised, e = True, _squid(m, n)
            else:
                tm, rest = lead_time(ln)
                if "date=" in ln and re.search(r'\btype="?(traffic|utm|event)"?', ln):
                    kv = {k: (q if q or v.startswith('"') else v) for k, v, q in _KV.findall(ln)}
                    if "date" in kv:
                        recognised, e = True, _forti(kv, n)
                if not recognised:
                    a = _ASA.search(rest)
                    if a:
                        recognised, e = True, _asa(a, n, tm)
                if not recognised:
                    x = _NF.search(rest)
                    if x:
                        recognised, e = True, _netfilter(x, n, tm, rest)
                if not recognised:
                    b = _BIND.search(rest)
                    if b:
                        recognised, e = True, _bind(b, n, tm)
                if not recognised and tm["t"] is not None:
                    o = _OVPN.match(rest)
                    if o:
                        recognised, e = True, _openvpn(o, n, tm)
        if e is not None:
            events.append(e)
            by_source[e["source"]] = by_source.get(e["source"], 0) + 1
        elif recognised:
            ignored += 1
        else:
            unrec += 1
    return {"events": events, "lines": min(len(lines), MAX_LINES), "by_source": by_source, "unrecognised_lines": unrec, "ignored_lines": ignored,
            "truncated": truncated}
