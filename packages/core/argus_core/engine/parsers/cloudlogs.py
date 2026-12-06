"""Exported cloud, SaaS and identity audit logs: recognition by content and normalisation into one event shape. PURE: bytes in, dicts out.

Sources (each detected per record from its own keys, never from a file name):
  aws_cloudtrail      CloudTrail records ({"Records": [...]} files, JSON arrays or JSON lines)
  gcp_audit           Google Cloud Audit Logs (LogEntry with protoPayload type AuditLog)
  google_workspace    Admin SDK Reports activities (kind admin#reports#activity); one event per `events[]` entry
  okta_system         Okta System Log events
  entra_signin        Microsoft Entra ID sign-in logs (Graph signIns, or Azure Monitor export with category SignInLogs)
  entra_audit         Microsoft Entra ID audit logs (Graph directoryAudits, or category AuditLogs)
  azure_activity      Azure Activity Log (control plane)
  m365_audit          Microsoft 365 Unified Audit Log records (JSON, or the CSV export whose AuditData column holds the JSON)

Containers: a JSON document holding a list under Records / value / items / records, a JSON array, JSON lines, or the M365 CSV export.
Records that are not JSON objects or match no known source are COUNTED, never interpreted. Values are bounded; request bodies are not copied
except an allowlist of identifiers that rules need (user, role and policy names, trail names, inbox-rule forwarding targets)."""
from __future__ import annotations

import csv
import io
import json
import re
from typing import Any, Optional

MAX_RECORDS = 200_000
SOURCES = ("aws_cloudtrail", "gcp_audit", "google_workspace", "okta_system", "entra_signin", "entra_audit", "azure_activity", "m365_audit")
_PARAM_KEYS = ("userName", "roleName", "policyArn", "groupName", "name", "trailName", "bucketName", "accessKeyId", "detectorId", "flowLogIds",
               "policyName", "instanceProfileName")
_FRAC = re.compile(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(\.\d+)?(Z|[+-]\d{2}:?\d{2})?$")


def _s(v: Any, n: int = 200) -> str:
    if v is None:
        return ""
    if isinstance(v, (dict, list)):
        v = json.dumps(v, sort_keys=True)[:n]
    return str(v)[:n]


def _g(d: Any, *path: str) -> Any:
    for p in path:
        if not isinstance(d, dict):
            return None
        d = d.get(p)
    return d


def norm_time(v: Any) -> tuple:
    """(iso string or None, has_zone). Fractions are cut to microseconds (GCP writes nanoseconds)."""
    if not isinstance(v, str):
        return None, False
    m = _FRAC.match(v.strip())
    if not m:
        return None, False
    frac = (m.group(2) or "")[:7]
    return m.group(1) + frac + (m.group(3) or ""), bool(m.group(3))


def _ip(v: Any) -> str:
    """Client IP without port: '1.2.3.4:5678' -> '1.2.3.4', '[::1]:443' -> '::1'."""
    s = _s(v, 64).strip()
    if s.startswith("[") and "]" in s:
        return s[1:s.index("]")]
    if s.count(":") == 1 and "." in s:
        return s.split(":", 1)[0]
    return s


# ---- detection ------------------------------------------------------------------------------------------------------------------------
_MARKS = (
    ("aws_cloudtrail", (b'"eventVersion"', b'"eventSource"'), "CloudTrail record keys eventVersion and eventSource"),
    ("gcp_audit", (b'"protoPayload"', b"google.cloud.audit.AuditLog"), "LogEntry with an AuditLog protoPayload"),
    ("google_workspace", (b"admin#reports#activity",), "Admin SDK Reports activity (kind admin#reports#activity)"),
    ("okta_system", (b'"eventType"', b'"published"'), "Okta System Log keys eventType and published"),
    ("entra_signin", (b'"SignInLogs"',), "Azure Monitor export with category SignInLogs"),
    ("entra_signin", (b'"userPrincipalName"', b'"createdDateTime"', b'"ipAddress"'), "Graph sign-in keys userPrincipalName, createdDateTime and ipAddress"),
    ("entra_audit", (b'"activityDisplayName"', b'"initiatedBy"'), "Graph directory audit keys activityDisplayName and initiatedBy"),
    ("m365_audit", (b'"Workload"', b'"Operation"', b'"CreationTime"'), "Unified Audit Log keys Workload, Operation and CreationTime"),
    ("azure_activity", (b'"operationName"', b'"resourceId"', b'"caller'), "Activity Log keys operationName, resourceId and caller"),
)


def detect(head: bytes) -> Optional[tuple]:
    """(evidence_type, signature, detail) for a text head that looks like an exported cloud audit log, else None."""
    h = head.lstrip(b"\xef\xbb\xbf \t\r\n")
    if not h or b"\x00" in h[:512]:
        return None
    if h[:1] in (b"{", b"["):
        for src, marks, why in _MARKS:
            if all(m in h for m in marks):
                return "cloud_audit_log", f"cloud_{src}", why
        return None
    first = h.split(b"\n", 1)[0]
    if b"CreationDate" in first and b"AuditData" in first and b"Operation" in first:
        return "cloud_audit_log", "cloud_m365_audit", "Microsoft 365 audit CSV export (CreationDate, Operations, AuditData columns)"
    return None


# ---- containers -----------------------------------------------------------------------------------------------------------------------
def _records(text: str) -> tuple:
    """(records, container, not_json_count)."""
    t = text.lstrip("﻿ \t\r\n")
    if t[:1] in ("{", "["):
        try:
            doc = json.loads(t)
        except ValueError:
            doc = None
        if isinstance(doc, list):
            return doc, "json_array", 0
        if isinstance(doc, dict):
            for k in ("Records", "value", "items", "records"):
                if isinstance(doc.get(k), list):
                    return doc[k], f"json_object.{k}", 0
            return [doc], "json_object", 0
        recs, bad = [], 0
        for line in t.splitlines():
            line = line.strip().rstrip(",")
            if not line or line in ("[", "]"):
                continue
            try:
                recs.append(json.loads(line))
            except ValueError:
                bad += 1
        return recs, "json_lines", bad
    first = t.split("\n", 1)[0]
    if "AuditData" in first:
        recs, bad = [], 0
        for row in csv.DictReader(io.StringIO(t)):
            try:
                recs.append(json.loads(row.get("AuditData") or ""))
            except ValueError:
                bad += 1
        return recs, "m365_csv", bad
    return [], "unknown", 0


# ---- per source -----------------------------------------------------------------------------------------------------------------------
def _base(src: str) -> dict:
    return {"source": src, "time": None, "time_zone": "explicit", "action": "", "service": "", "actor": "", "actor_type": "", "ip": "", "user_agent": "",
            "outcome": "unknown", "error": "", "mfa": None, "target": "", "region": "", "category": "activity", "params": {}}


def _cloudtrail(r: dict) -> list:
    e = _base("aws_cloudtrail")
    ui = r.get("userIdentity") or {}
    e.update(action=_s(r.get("eventName"), 100), service=_s(r.get("eventSource"), 100), actor=_s(ui.get("arn") or ui.get("userName") or ui.get("principalId")),
             actor_type=_s(ui.get("type"), 40), ip=_ip(r.get("sourceIPAddress")), user_agent=_s(r.get("userAgent")), region=_s(r.get("awsRegion"), 40),
             error=_s(r.get("errorCode"), 100))
    e["time"] = r.get("eventTime")
    e["outcome"] = "failure" if r.get("errorCode") else "success"
    if e["action"] == "ConsoleLogin":
        e["category"] = "signin"
        res = _g(r, "responseElements", "ConsoleLogin")
        if res == "Failure":
            e["outcome"], e["error"] = "failure", e["error"] or _s(r.get("errorMessage"), 100) or "Failure"
        mfa = _g(r, "additionalEventData", "MFAUsed")
        e["mfa"] = True if mfa == "Yes" else False if mfa == "No" else None
    else:
        a = _g(ui, "sessionContext", "attributes", "mfaAuthenticated")
        e["mfa"] = True if a == "true" else False if a == "false" else None
    rp = r.get("requestParameters") if isinstance(r.get("requestParameters"), dict) else {}
    e["params"] = {k: _s(rp[k]) for k in _PARAM_KEYS if k in rp and not isinstance(rp[k], dict)}
    e["target"] = next((e["params"][k] for k in ("userName", "roleName", "name", "trailName", "bucketName", "groupName") if k in e["params"]), "")
    e["account"] = _s(r.get("recipientAccountId"), 20)
    return [e]


def _gcp(r: dict) -> list:
    e = _base("gcp_audit")
    p = r.get("protoPayload") or {}
    code = _g(p, "status", "code")
    e.update(action=_s(p.get("methodName"), 150), service=_s(p.get("serviceName"), 100), actor=_s(_g(p, "authenticationInfo", "principalEmail")),
             ip=_ip(_g(p, "requestMetadata", "callerIp")), user_agent=_s(_g(p, "requestMetadata", "callerSuppliedUserAgent")), target=_s(p.get("resourceName")),
             outcome="failure" if isinstance(code, int) and code != 0 else "success", error=_s(_g(p, "status", "message"), 150))
    e["time"] = r.get("timestamp")
    return [e]


def _workspace(r: dict) -> list:
    out = []
    for i, ev in enumerate((r.get("events") or [])[:50]):
        if not isinstance(ev, dict):
            continue
        e = _base("google_workspace")
        app = _s(_g(r, "id", "applicationName"), 40)
        name = _s(ev.get("name"), 100)
        params = {}
        for p in (ev.get("parameters") or [])[:30]:
            if isinstance(p, dict) and isinstance(p.get("name"), str):
                v = p.get("value", p.get("multiValue", p.get("boolValue", p.get("intValue"))))
                params[p["name"][:60]] = _s(v)
        e.update(action=name, service=app, actor=_s(_g(r, "actor", "email")), ip=_ip(r.get("ipAddress")), params=params,
                 target=params.get("USER_EMAIL", "") or params.get("ROLE_NAME", ""))
        e["time"] = _g(r, "id", "time")
        e["sub"] = i
        if app == "login":
            e["category"] = "signin" if name in ("login_success", "login_failure") else "activity"
            e["outcome"] = "failure" if name == "login_failure" else "success" if name == "login_success" else "unknown"
            ch = params.get("login_challenge_method", "")
            e["mfa"] = None if not ch else ("password" not in ch or any(x in ch for x in ("totp", "security_key", "google_prompt", "backup_code", "idv")))
        else:
            e["outcome"] = "success"
        out.append(e)
    return out


def _okta(r: dict) -> list:
    e = _base("okta_system")
    res = _s(_g(r, "outcome", "result"), 40).upper()
    tgt = r.get("target") or []
    et = _s(r.get("eventType"), 100)
    e.update(action=et, service="okta", actor=_s(_g(r, "actor", "alternateId")), actor_type=_s(_g(r, "actor", "type"), 40),
             ip=_ip(_g(r, "client", "ipAddress")), user_agent=_s(_g(r, "client", "userAgent", "rawUserAgent")),
             outcome="success" if res == "SUCCESS" else "failure" if res in ("FAILURE", "DENY") else "unknown", error=_s(_g(r, "outcome", "reason"), 150),
             target=_s(tgt[0].get("alternateId") or tgt[0].get("displayName")) if tgt and isinstance(tgt[0], dict) else "")
    e["time"] = r.get("published")
    if et in ("user.session.start", "user.authentication.sso", "user.authentication.auth_via_mfa"):
        e["category"] = "signin"
    if et == "user.session.start":
        f = _s(_g(r, "authenticationContext", "credentialType"), 40)
        e["params"] = {"credential_type": f} if f else {}
    return [e]


def _entra_signin(r: dict) -> list:
    e = _base("entra_signin")
    p = r.get("properties") if isinstance(r.get("properties"), dict) else r
    code = _g(p, "status", "errorCode")
    req = _s(p.get("authenticationRequirement"), 60)
    e.update(action="sign-in", service=_s(p.get("appDisplayName"), 100), actor=_s(p.get("userPrincipalName")), ip=_ip(p.get("ipAddress") or r.get("callerIpAddress")),
             user_agent=_s(p.get("userAgent")), category="signin", region=_s(_g(p, "location", "countryOrRegion"), 10),
             outcome="success" if code == 0 or code == "0" else "failure" if code not in (None, "") else "unknown",
             error=(f"{code}: " + _s(_g(p, "status", "failureReason"), 120)) if code not in (None, 0, "0", "") else "",
             mfa=True if req == "multiFactorAuthentication" else False if req == "singleFactorAuthentication" else None)
    e["params"] = {k: _s(p.get(k), 60) for k in ("clientAppUsed", "conditionalAccessStatus", "riskLevelDuringSignIn") if p.get(k)}
    e["error_code"] = code
    e["time"] = p.get("createdDateTime") or r.get("time")
    return [e]


def _entra_audit(r: dict) -> list:
    e = _base("entra_audit")
    p = r.get("properties") if isinstance(r.get("properties"), dict) else r
    by = p.get("initiatedBy") or {}
    tr = p.get("targetResources") or []
    t0 = tr[0] if tr and isinstance(tr[0], dict) else {}
    e.update(action=_s(p.get("activityDisplayName"), 150), service=_s(p.get("category"), 60),
             actor=_s(_g(by, "user", "userPrincipalName") or _g(by, "app", "displayName")), ip=_ip(_g(by, "user", "ipAddress")),
             outcome="success" if _s(p.get("result")).lower() == "success" else "failure" if _s(p.get("result")).lower() == "failure" else "unknown",
             error=_s(p.get("resultReason"), 150), target=_s(t0.get("userPrincipalName") or t0.get("displayName")))
    e["time"] = p.get("activityDateTime") or r.get("time")
    return [e]


def _azure_activity(r: dict) -> list:
    e = _base("azure_activity")
    op = r.get("operationName")
    st = r.get("status")
    op = op.get("value") if isinstance(op, dict) else op
    st = st.get("value") if isinstance(st, dict) else st
    e.update(action=_s(op, 150), service=_s(r.get("category") if not isinstance(r.get("category"), dict) else r["category"].get("value"), 60),
             actor=_s(r.get("caller")), ip=_ip(r.get("callerIpAddress")), target=_s(r.get("resourceId"), 300),
             outcome="success" if _s(st) in ("Succeeded", "Success") else "failure" if _s(st) == "Failed" else "unknown")
    e["time"] = r.get("eventTimestamp") or r.get("time")
    return [e]


_FWD = ("ForwardTo", "ForwardAsAttachmentTo", "RedirectTo", "ForwardingSmtpAddress", "ForwardingAddress")


def _m365(r: dict) -> list:
    e = _base("m365_audit")
    op = _s(r.get("Operation"), 100)
    e.update(action=op, service=_s(r.get("Workload"), 60), actor=_s(r.get("UserId")), ip=_ip(r.get("ClientIP") or r.get("ActorIpAddress")),
             target=_s(r.get("ObjectId"), 300), error=_s(r.get("LogonError"), 100))
    rs = _s(r.get("ResultStatus"), 40).lower()
    e["outcome"] = "failure" if rs in ("failed", "failure") or op == "UserLoginFailed" else "success" if rs in ("succeeded", "success", "true", "") else "unknown"
    if op in ("UserLoggedIn", "UserLoginFailed"):
        e["category"] = "signin"
    params = {}
    for p in (r.get("Parameters") or [])[:40]:
        if isinstance(p, dict) and p.get("Name") in _FWD + ("Name", "Identity", "DeleteMessage", "MoveToFolder", "DeliverToMailboxAndForward"):
            params[p["Name"]] = _s(p.get("Value"))
    e["params"] = params
    t, zone = norm_time(r.get("CreationTime"))
    e["time"] = r.get("CreationTime")
    if t and not zone:
        e["time_zone"] = "utc_documented"         # Microsoft documents CreationTime in the Unified Audit Log as UTC
    return [e]


def _kind(r: dict) -> Optional[str]:
    if "eventSource" in r and "eventName" in r:
        return "aws_cloudtrail"
    if isinstance(r.get("protoPayload"), dict):
        return "gcp_audit"
    if r.get("kind") == "admin#reports#activity":
        return "google_workspace"
    if "eventType" in r and "published" in r:
        return "okta_system"
    if r.get("category") == "SignInLogs" or ("userPrincipalName" in r and "createdDateTime" in r):
        return "entra_signin"
    if r.get("category") == "AuditLogs" or "activityDisplayName" in r:
        return "entra_audit"
    if "Workload" in r and "Operation" in r:
        return "m365_audit"
    if "operationName" in r and ("caller" in r or "callerIpAddress" in r):
        return "azure_activity"
    return None


_FN = {"aws_cloudtrail": _cloudtrail, "gcp_audit": _gcp, "google_workspace": _workspace, "okta_system": _okta, "entra_signin": _entra_signin,
       "entra_audit": _entra_audit, "azure_activity": _azure_activity, "m365_audit": _m365}


def parse(data: bytes) -> dict:
    text = data.decode("utf-8", "replace")
    recs, container, not_json = _records(text)
    truncated = len(recs) > MAX_RECORDS
    events, unknown, by_source = [], 0, {}
    for n, r in enumerate(recs[:MAX_RECORDS], 1):
        k = _kind(r) if isinstance(r, dict) else None
        if k is None:
            unknown += 1
            continue
        for e in _FN[k](r):
            t, zone = norm_time(e["time"])
            if t is None:
                e["time"], e["time_zone"] = None, "missing"
            else:
                e["time"] = t
                if not zone and e["time_zone"] != "utc_documented":
                    e["time_zone"] = "none"
            e["record"] = n
            events.append(e)
            by_source[k] = by_source.get(k, 0) + 1
    return {"container": container, "records": len(recs), "events": events, "not_json": not_json, "unrecognised_records": unknown, "by_source": by_source,
            "truncated": truncated}
