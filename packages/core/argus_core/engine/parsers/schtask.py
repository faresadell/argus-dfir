"""Windows Task Scheduler task definition (the XML files under C:\\Windows\\System32\\Tasks). PURE: bytes in, dict out; read-only.

Read: registration (URI, author, date, description), triggers by kind, principal (user or SID, logon type, run level), settings (hidden,
enabled), and actions (Exec command/arguments/working directory, COM handler class ids). Nothing is executed or resolved: environment
variables in commands stay as written.

Safety: Task XML never carries a document type declaration, so input with <!DOCTYPE or <!ENTITY is refused before parsing; no entity is
ever expanded and no external resource is fetched. Registration dates without a zone suffix are local time of the host, zone unknown,
and are reported as such, never converted."""
from __future__ import annotations

import re
import xml.etree.ElementTree as ET

NS = "{http://schemas.microsoft.com/windows/2004/02/mit/task}"
MAX_BYTES = 1024 * 1024
_ZONED = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$")
_LOCAL = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?$")
WELL_KNOWN_SIDS = {"S-1-5-18": "SYSTEM", "S-1-5-19": "LOCAL SERVICE", "S-1-5-20": "NETWORK SERVICE"}


def _text(b: bytes) -> str:
    if b[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return b.decode("utf-16")
    if b[:3] == b"\xef\xbb\xbf":
        return b[3:].decode("utf-8")
    if len(b) > 1 and b[1:2] == b"\0":
        return b.decode("utf-16-le")
    return b.decode("utf-8")


def detect(head: bytes) -> bool:
    h = head[:2048]
    utf16 = h[:2] in (b"\xff\xfe", b"\xfe\xff") or h[1:2] == b"\0"
    t = h.decode("utf-16-be" if h[:2] == b"\xfe\xff" else "utf-16-le", "ignore") if utf16 else h.decode("utf-8", "ignore")
    return "<Task" in t and "schemas.microsoft.com/windows/2004/02/mit/task" in t


def _q(path: str) -> str:
    """'A/B' -> '{ns}A/{ns}B' for ElementTree lookups in the task namespace."""
    return "/".join(NS + part for part in path.split("/"))


def _t(el, path):
    x = el.find(path)
    return x.text.strip() if x is not None and x.text else None


def parse(data: bytes) -> dict:
    if len(data) > MAX_BYTES:
        raise ValueError("task XML larger than 1 MiB")
    try:
        text = _text(data)
    except UnicodeDecodeError:
        raise ValueError("task XML is not valid UTF-8 or UTF-16")
    if re.search(r"<!(DOCTYPE|ENTITY)", text, re.I):
        raise ValueError("task XML with a document type declaration is refused (never present in Task Scheduler files)")
    text = re.sub(r"^\s*<\?xml[^>]*\?>", "", text)                 # the declared encoding no longer applies to a decoded string
    try:
        root = ET.fromstring(text)
    except ET.ParseError as e:
        raise ValueError(f"not well-formed XML: {e}"[:200])
    if root.tag != NS + "Task":
        raise ValueError("not a Task Scheduler task definition")
    reg = root.find(NS + "RegistrationInfo")
    date = _t(reg, NS + "Date") if reg is not None else None
    trig_el = root.find(NS + "Triggers")
    triggers = []
    for t in (list(trig_el) if trig_el is not None else []):
        triggers.append({"kind": t.tag.replace(NS, ""), "enabled": (_t(t, NS + "Enabled") or "true").lower() != "false",
                         "start": _t(t, NS + "StartBoundary"), "user": _t(t, NS + "UserId"),
                         "repetition": _t(t, _q("Repetition/Interval"))})
    pr = root.find(_q("Principals/Principal"))
    user = _t(pr, NS + "UserId") if pr is not None else None
    group = _t(pr, NS + "GroupId") if pr is not None else None
    actions = []
    act_el = root.find(NS + "Actions")
    for a in (list(act_el) if act_el is not None else []):
        kind = a.tag.replace(NS, "")
        if kind == "Exec":
            actions.append({"kind": "Exec", "command": (_t(a, NS + "Command") or "")[:1024], "arguments": (_t(a, NS + "Arguments") or "")[:4096],
                            "working_dir": (_t(a, NS + "WorkingDirectory") or "")[:1024]})
        elif kind == "ComHandler":
            actions.append({"kind": "ComHandler", "class_id": (_t(a, NS + "ClassId") or "")[:64], "data": (_t(a, NS + "Data") or "")[:512]})
        else:
            actions.append({"kind": kind})
    settings = root.find(NS + "Settings")
    flag = lambda name, default: ((_t(settings, NS + name) if settings is not None else None) or default).lower() == "true"  # noqa: E731
    return {"uri": _t(reg, NS + "URI") if reg is not None else None, "author": _t(reg, NS + "Author") if reg is not None else None,
            "description": ((_t(reg, NS + "Description") if reg is not None else None) or "")[:500],
            "registered": date, "registered_zone": "utc_or_offset" if date and _ZONED.match(date) else "local_unknown" if date and _LOCAL.match(date) else None,
            "triggers": triggers[:50], "principal": {"user": user, "user_name": WELL_KNOWN_SIDS.get(user or ""), "group": group,
                                                     "logon_type": _t(pr, NS + "LogonType") if pr is not None else None,
                                                     "run_level": _t(pr, NS + "RunLevel") if pr is not None else None},
            "hidden": flag("Hidden", "false"), "enabled": flag("Enabled", "true"), "actions": actions[:32], "version": root.get("version")}
