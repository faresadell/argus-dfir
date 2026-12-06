"""Email messages (RFC 5322 .eml) and mailboxes (mbox): recognition by content and a bounded, read-only description of each message. PURE: bytes in,
dicts out, standard library only.

Nothing in a message is executed, rendered, fetched or written to disk. Attachments are decoded in memory only to HASH them (SHA-256, SHA-1) and to
read their first bytes for a type signature; an OOXML/ZIP attachment's central directory is listed (names and the encryption flag) without
decompressing any member. Links are extracted as text with their query strings removed; none is followed. Header values are bounded and decoded
from RFC 2047 encoded words; a header that cannot be decoded is kept as its raw text."""
from __future__ import annotations

import hashlib
import io
import re
import zipfile
from datetime import timezone
from email import message_from_bytes, policy
from email.header import decode_header, make_header
from email.message import Message
from email.utils import getaddresses, parseaddr, parsedate_to_datetime
from html.parser import HTMLParser
from typing import Any, Optional
from urllib.parse import urlsplit

MAX_MESSAGES = 10_000
MAX_PARTS = 300
MAX_URLS = 200
MAX_BODY = 2 * 1024 * 1024
KNOWN = (b"received", b"from", b"to", b"cc", b"subject", b"date", b"message-id", b"return-path", b"mime-version", b"delivered-to", b"content-type",
         b"x-mailer", b"authentication-results", b"dkim-signature", b"reply-to", b"x-originating-ip", b"arc-seal", b"received-spf", b"user-agent")
ANCHORS = (b"from", b"received", b"message-id", b"return-path")
_HDR = re.compile(rb"^([A-Za-z][A-Za-z0-9-]{0,76}):")
_SEP = rb"From \S+ +[A-Z][a-z]{2} [A-Z][a-z]{2} +\d{1,2} \d{1,2}:\d{2}[^\n]*"      # asctime date, as mbox writers put it
_MBOX_FROM = re.compile(rb"^" + _SEP + rb"$")
_SPLIT = re.compile(rb"(?:^|\n)(" + _SEP + rb")\n")
RISKY_EXT = ("exe", "scr", "com", "pif", "bat", "cmd", "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta", "ps1", "psm1", "lnk", "jar", "msi", "msix", "dll",
             "cpl", "reg", "iso", "img", "vhd", "vhdx", "one", "chm", "appx", "application", "url", "svg", "xll", "iqy", "slk")
MACRO_EXT = ("docm", "dotm", "xlsm", "xltm", "xlam", "pptm", "potm", "ppsm", "sldm")
DOC_EXT = ("pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "rtf", "jpg", "jpeg", "png", "gif", "csv", "htm", "html", "zip")
EXPECT = {"pdf": "pdf", "docx": "office_document", "xlsx": "office_document", "pptx": "office_document", "jpg": "image", "jpeg": "image", "png": "image",
          "zip": "archive", "gz": "archive", "7z": "archive", "exe": "executable", "dll": "executable"}
EXEC_NAMES = ("exe", "dll", "scr", "com", "pif", "cpl", "sys", "msi", "ocx", "drv", "efi", "so", "elf", "bin", "")
_URL = re.compile(r"""https?://[^\s"'<>()\[\]{}]{1,2000}""", re.I)
_HOSTISH = re.compile(r"^(?:https?://)?((?:[a-z0-9-]+\.)+[a-z]{2,63})(?:[/:?#]|$)", re.I)
_ADDR_IN_NAME = re.compile(r"[A-Za-z0-9._%+-]+@((?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,63})")
_AUTH = re.compile(r"\b(spf|dkim|dmarc|arc)\s*=\s*([a-z]+)", re.I)
_RECV_FROM = re.compile(r"^\s*from\s+(\S+)", re.I)
_RECV_BY = re.compile(r"\bby\s+(\S+)", re.I)
_RECV_IP = re.compile(r"\[((?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F:]{3,39})\]")


def _clean(s: Any, n: int = 300) -> str:
    return "".join(c if c.isprintable() else " " for c in str(s if s is not None else ""))[:n].strip()


def _dec(v: Any, n: int = 300) -> str:
    """RFC 2047 decoded header text, bounded; the raw text when it cannot be decoded."""
    if v is None:
        return ""
    try:
        return _clean(str(make_header(decode_header(str(v)))), n)
    except Exception:                       # malformed encoded words: keep what the header literally says
        return _clean(v, n)


def _domain(addr: str) -> str:
    return addr.rsplit("@", 1)[1].lower().rstrip(".>") if "@" in addr else ""


def _host(url: str) -> str:
    try:
        h = (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""
    return h[4:] if h.startswith("www.") else h


def _strip_query(url: str) -> str:
    try:
        p = urlsplit(url)
        return f"{p.scheme}://{p.netloc}{p.path}"[:300]
    except ValueError:
        return url.split("?", 1)[0][:300]


def _is_header_block(lines: list) -> int:
    """Number of distinct known header names when `lines` are all header or continuation lines (up to the first blank line), else 0."""
    names = set()
    for ln in lines:
        if not ln.strip():
            break
        if ln[:1] in (b" ", b"\t"):
            continue
        m = _HDR.match(ln)
        if not m:
            return 0
        names.add(m.group(1).lower())
    k = names & set(KNOWN)
    return len(k) if k & set(ANCHORS) else 0


def detect(head: bytes) -> Optional[tuple]:
    """(evidence_type, signature, detail) for a head that is an RFC 5322 message or an mbox, else None. The last header line of the head may be cut."""
    h = head.lstrip(b"\xef\xbb\xbf")
    if not h or b"\x00" in h[:1024]:
        return None
    lines = h.replace(b"\r\n", b"\n").split(b"\n")
    if len(lines) > 1:
        lines = lines[:-1]                                      # the final line of the head may be truncated mid-header
    if lines and _MBOX_FROM.match(lines[0]):
        n = _is_header_block(lines[1:])
        if n >= 3:
            return "email_mbox", "mbox_from_line", f"mbox 'From ' separator line followed by an RFC 5322 header block ({n} known header names)"
        return None
    n = _is_header_block(lines)
    if n >= 3:
        return "email_message", "rfc5322_headers", f"RFC 5322 header block at offset 0 ({n} known header names, including From/Received/Message-ID/Return-Path)"
    return None


def split_mbox(data: bytes) -> list:
    """Messages of an mbox: the text between 'From ' separator lines at the start of a line. mboxrd '>From ' quoting is left as it is in bodies."""
    data = data.replace(b"\r\n", b"\n")
    starts = [m.end() for m in _SPLIT.finditer(data)]
    bounds = [m.start() for m in _SPLIT.finditer(data)][1:] + [len(data)]
    return [data[s:e] for s, e in zip(starts, bounds)]


class _Links(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list = []
        self._href: Optional[str] = None
        self._text: list = []

    def handle_starttag(self, tag, attrs):
        if tag == "a" and len(self.links) < MAX_URLS:
            self._href = dict(attrs).get("href") or ""
            self._text = []

    def handle_data(self, d):
        if self._href is not None:
            self._text.append(d)

    def handle_endtag(self, tag):
        if tag == "a" and self._href is not None:
            self.links.append((self._href.strip(), " ".join("".join(self._text).split())[:300]))
            self._href = None


def _text(part: Message) -> str:
    raw = part.get_payload(decode=True) or b""
    cs = part.get_content_charset() or "utf-8"
    try:
        return raw[:MAX_BODY].decode(cs, errors="replace")
    except LookupError:
        return raw[:MAX_BODY].decode("utf-8", errors="replace")


def _zip_facts(payload: bytes) -> dict:
    """Central-directory facts of a ZIP/OOXML attachment: member count, macro project, encrypted members. No member is decompressed."""
    try:
        with zipfile.ZipFile(io.BytesIO(payload)) as z:
            infos = z.infolist()[:5000]
    except (zipfile.BadZipFile, ValueError, OSError, NotImplementedError):
        return {}
    names = [i.filename for i in infos]
    return {"members": len(infos), "macro_project": any(n.lower().endswith("vbaproject.bin") for n in names),
            "encrypted_members": sum(1 for i in infos if i.flag_bits & 0x1),
            "risky_members": sorted({n[:120] for n in names if n.rsplit(".", 1)[-1].lower() in RISKY_EXT and "." in n})[:10]}


def _attachment(part: Message, idx: int) -> dict:
    from ..classify import classify_head
    payload = part.get_payload(decode=True)
    if not isinstance(payload, (bytes, bytearray)):
        payload = b""
    payload = bytes(payload)
    name = _dec(part.get_filename() or part.get_param("name") or "", 200)
    ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
    prev = name.rsplit(".", 2)[-2].lower() if name.count(".") >= 2 else ""
    det = classify_head(payload[:2048], len(payload))["evidence_type"] if payload else "unknown"
    facts = _zip_facts(payload) if payload[:4] == b"PK\x03\x04" else {}
    reasons = []
    if det == "executable":
        reasons.append("executable content (PE/ELF header)")
    if ext in RISKY_EXT:
        reasons.append(f"'.{ext}' runs code or mounts content when opened")
    if ext in RISKY_EXT and prev in DOC_EXT:
        reasons.append(f"double extension '.{prev}.{ext}'")
    if ext in MACRO_EXT or facts.get("macro_project"):
        reasons.append("Office macro project")
    if facts.get("encrypted_members"):
        reasons.append(f"password-protected archive ({facts['encrypted_members']} encrypted member(s)): content cannot be inspected")
    if facts.get("risky_members"):
        reasons.append("archive contains " + ", ".join(facts["risky_members"][:5]))
    mismatch = None
    if det != "unknown" and ext in EXPECT and EXPECT[ext] != det and not (EXPECT[ext] == "archive" and det == "office_document"):
        mismatch = f"named '.{ext}' but the content is {det}"
    elif det == "executable" and ext not in EXEC_NAMES:
        mismatch = f"named '.{ext}' but the content is executable"
    if mismatch:
        reasons.append(mismatch)
    return {"part": idx, "filename": name, "extension": ext, "declared_type": _clean(part.get_content_type(), 100), "size": len(payload),
            "sha256": hashlib.sha256(payload).hexdigest(), "sha1": hashlib.sha1(payload).hexdigest(), "detected_type": det,
            "zip": facts, "type_mismatch": mismatch, "risk_reasons": reasons,
            "severity": "high" if (det == "executable" or mismatch or "double extension" in " ".join(reasons)) else "medium" if reasons else None}


def _received(v: str) -> dict:
    body, _, date = v.rpartition(";")
    if not body:
        body, date = v, ""
    t, tz = _date(date)
    m_from, m_by, m_ip = _RECV_FROM.search(body), _RECV_BY.search(body), _RECV_IP.search(body)
    return {"from": _clean(m_from.group(1), 120) if m_from else "", "by": _clean(m_by.group(1), 120) if m_by else "",
            "ip": m_ip.group(1) if m_ip else "", "time": t, "time_zone": tz}


def _date(v: Any) -> tuple:
    """(ISO-8601 text or None, 'offset' | 'none'). RFC 5322 '-0000' means the zone is unknown and is reported as none."""
    s = str(v or "").strip()
    if not s:
        return None, "none"
    try:
        d = parsedate_to_datetime(s)
    except (TypeError, ValueError, IndexError, OverflowError):
        return None, "none"
    if d is None:
        return None, "none"
    if d.tzinfo is None or "-0000" in s:
        return d.replace(tzinfo=None).isoformat(), "none"
    return d.isoformat(), "offset"


def describe(raw: bytes, number: int) -> dict:
    msg = message_from_bytes(raw, policy=policy.compat32)
    frm_name, frm_addr = parseaddr(_dec(msg.get("From", ""), 400))
    rt = parseaddr(_dec(msg.get("Reply-To", ""), 400))[1]
    rp = parseaddr(_dec(msg.get("Return-Path", ""), 400))[1]
    to = [a for _, a in getaddresses([_dec(x, 2000) for x in (msg.get_all("To") or []) + (msg.get_all("Cc") or [])]) if a][:200]
    recv = [_received(_dec(x, 2000)) for x in (msg.get_all("Received") or [])[:50]]
    ar = [_dec(x, 2000) for x in (msg.get_all("Authentication-Results") or [])[:10]]
    auth, authserv = {}, ""
    if ar:                                                      # the TOPMOST header is the one the receiving system added; lower ones can be forged
        authserv = _clean(ar[0].split(";", 1)[0], 120)
        for k, val in _AUTH.findall(ar[0]):
            auth.setdefault(k.lower(), val.lower())
    date, date_tz = _date(msg.get("Date"))
    atts, urls, links, parts, text_parts = [], [], [], 0, 0
    for part in msg.walk():
        parts += 1
        if parts > MAX_PARTS:
            break
        if part.is_multipart():
            continue
        disp = (part.get("Content-Disposition") or "").lower()
        ctype = part.get_content_type()
        named = bool(part.get_filename() or part.get_param("name"))
        if "attachment" in disp or named or not (ctype.startswith("text/") or ctype == "message/rfc822"):
            atts.append(_attachment(part, parts))
            continue
        text_parts += 1
        body = _text(part)
        if ctype == "text/html":
            p = _Links()
            try:
                p.feed(body)
                p.close()
            except Exception:                   # malformed HTML: links found so far are kept
                pass
            for href, txt in p.links:
                if href.lower().startswith(("http://", "https://")):
                    urls.append(href)
                    m = _HOSTISH.match(txt.strip())
                    if m:
                        shown = m.group(1).lower()
                        shown = shown[4:] if shown.startswith("www.") else shown
                        real = _host(href)
                        if real and shown != real and not real.endswith("." + shown):
                            links.append({"shown": shown[:200], "target_host": real[:200], "target": _strip_query(href)})
        urls.extend(_URL.findall(body)[:MAX_URLS])
    uniq = sorted({_strip_query(u) for u in urls})[:MAX_URLS]
    ndom = _ADDR_IN_NAME.findall(frm_name)
    fd = _domain(frm_addr)
    return {"number": number, "message_id": _clean(msg.get("Message-ID", ""), 200), "subject": _dec(msg.get("Subject", ""), 200),
            "from": _clean(frm_addr, 200), "from_name": _clean(frm_name, 200), "from_domain": fd, "reply_to": _clean(rt, 200), "reply_to_domain": _domain(rt),
            "return_path": _clean(rp, 200), "return_path_domain": _domain(rp), "recipients": len(to), "recipient_domains": sorted({_domain(a) for a in to})[:20],
            "date": date, "date_zone": date_tz, "received": recv, "auth": auth, "authserv_id": authserv,
            "x_mailer": _dec(msg.get("X-Mailer") or msg.get("User-Agent") or "", 120), "x_originating_ip": _clean(msg.get("X-Originating-IP", ""), 64).strip("[]"),
            "attachments": atts, "urls": uniq, "url_hosts": sorted({_host(u) for u in uniq if _host(u)})[:50], "link_mismatches": links[:20],
            "display_name_domains": sorted({d.lower() for d in ndom if d.lower() != fd})[:5], "parts": parts, "parts_truncated": parts > MAX_PARTS,
            "defects": len(getattr(msg, "defects", []) or []), "text_parts": text_parts}


def parse(data: bytes, kind: str) -> dict:
    """kind: 'email_message' or 'email_mbox'. -> {container, messages: [...], messages_total, truncated, unreadable}."""
    raws = split_mbox(data) if kind == "email_mbox" else [data]
    truncated = len(raws) > MAX_MESSAGES
    out, bad = [], 0
    for i, raw in enumerate(raws[:MAX_MESSAGES], 1):
        try:
            out.append(describe(raw, i))
        except Exception:                       # one malformed message must not hide the others; it is counted
            bad += 1
    return {"container": "mbox" if kind == "email_mbox" else "eml", "messages": out, "messages_total": len(raws), "truncated": truncated, "unreadable": bad}


def utc_of(iso: Optional[str]) -> Optional[str]:
    from datetime import datetime
    if not iso:
        return None
    try:
        return datetime.fromisoformat(iso).astimezone(timezone.utc).isoformat()
    except ValueError:
        return None
