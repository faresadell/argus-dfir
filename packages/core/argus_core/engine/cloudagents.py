"""Cloud, SaaS and identity audit-log specialist: offline analysis of EXPORTED logs (CloudTrail, GCP audit, Google Workspace, Okta, Entra ID sign-in
and audit, Azure Activity, Microsoft 365 Unified Audit Log). One in-process tool over the bounded analysis gate; deterministic rules only. Every
finding cites the record numbers it rests on. Nothing is fetched from a cloud API: live connectors need a credential vault design and are not built."""
from __future__ import annotations

from typing import Any, Mapping

from ..errors import ValidationError
from .agents import Agent, AgentSpec, CapabilitySpec
from .builtin import _ID, _SHA, _actor, _guard, _in_case, _obj
from .contracts import ExecutionContext, Task, TaskRejected, ToolFailed
from .forensics import _ANY, _IN, SUM_OUT
from .parsers import cloudlogs as CL
from .results import EvidenceRef, Result
from .tools import AVAILABLE, DEGRADED, ToolRegistry, ToolSpec

MAX_LOG = 64 * 1024 * 1024
MAX_EVENTS_OUT = 50_000
MAX_TIMELINE = 500
OUT = _obj({"evidence_id": _ID, "evidence_sha256": _SHA, "input_truncated": {"type": "boolean"}, "log": _ANY},
           ["evidence_id", "evidence_sha256", "input_truncated", "log"])

SPRAY_ACTORS = 5          # distinct accounts failing from one address
BRUTE_FAILS = 10          # failures against one account from one address
SUCCESS_AFTER = 5         # failures from one address followed by a success from it
FATIGUE_PUSHES = 3        # denied / unanswered MFA pushes for one account
DENIED_BURST = 20         # AccessDenied-class errors by one actor

LOGGING_OFF = {
    "aws_cloudtrail": ("StopLogging", "DeleteTrail", "UpdateTrail", "PutEventSelectors", "DeleteFlowLogs", "DeleteDetector", "StopConfigurationRecorder",
                       "DeleteConfigurationRecorder", "DisableSecurityHub", "DeleteLogGroup"),
    "gcp_audit": ("google.logging.v2.ConfigServiceV2.DeleteSink", "google.logging.v2.ConfigServiceV2.UpdateSink", "google.logging.v2.ConfigServiceV2.DeleteBucket"),
    "m365_audit": ("Set-AdminAuditLogConfig", "Set-MailboxAuditBypassAssociation"),
    "azure_activity": ("microsoft.insights/diagnosticsettings/delete",),
}
PRIV = {
    "aws_cloudtrail": ("CreateUser", "CreateAccessKey", "CreateLoginProfile", "UpdateLoginProfile", "AttachUserPolicy", "AttachRolePolicy", "AttachGroupPolicy",
                       "PutUserPolicy", "PutRolePolicy", "PutGroupPolicy", "AddUserToGroup", "CreatePolicyVersion", "SetDefaultPolicyVersion",
                       "UpdateAssumeRolePolicy", "CreateRole"),
    "gcp_audit": ("SetIamPolicy", "google.iam.admin.v1.CreateServiceAccountKey", "google.iam.admin.v1.CreateServiceAccount"),
    "entra_audit": ("Add member to role", "Add eligible member to role", "Add service principal credentials", "Update application – Certificates and secrets management",
                    "Consent to application", "Add app role assignment to service principal", "Add delegated permission grant", "Add owner to application",
                    "Add user", "Reset user password"),
    "okta_system": ("user.account.privilege.grant", "group.privilege.grant", "system.api_token.create", "application.policy.sign_on.deactivate",
                    "policy.lifecycle.deactivate", "user.mfa.factor.reset_all", "user.mfa.factor.deactivate"),
    "google_workspace": ("ASSIGN_ROLE", "GRANT_ADMIN_PRIVILEGE", "CREATE_ROLE", "ADD_PRIVILEGE", "CHANGE_PASSWORD", "TOGGLE_OAUTH_ACCESS_TO_ALL_APIS"),
    "azure_activity": ("microsoft.authorization/roleassignments/write", "microsoft.authorization/roledefinitions/write"),
    "m365_audit": ("Add member to role.", "Add-MailboxPermission", "Add-RecipientPermission", "New-ManagementRoleAssignment"),
}
FATIGUE_OKTA = ("system.push.send_factor_verify_push", "user.mfa.okta_verify.deny_push")
DENIED = ("AccessDenied", "UnauthorizedOperation", "Client.UnauthorizedOperation", "AuthorizationFailed", "PERMISSION_DENIED")


def register_cloud_tools(tools: ToolRegistry, svc: Any) -> None:
    def cloud_tool(call, p: Mapping[str, Any]) -> Mapping[str, Any]:
        _in_case(svc, call, p["evidence_id"])
        lic = svc.license_state()
        if "cloud_logs" not in lic.get("features", ()):                      # server-side entitlement: the plan must include cloud log forensics
            raise ToolFailed(f"the {(lic.get('license') or {}).get('plan', 'current')} plan does not include cloud log forensics", code="license_feature")
        r = svc._read_for_parse_as(_actor(call), p["evidence_id"], "cloud.audit_log", MAX_LOG)
        data = r["data"]
        if CL.detect(data[:4096]) is None:
            raise ToolFailed("content is not a recognised cloud audit log export", code="unsupported_input")
        log = CL.parse(data)
        if not log["events"]:
            raise ToolFailed(f"no recognised audit records ({log['records']} record(s), container {log['container']})", code="unsupported_input")
        log["events_total"] = len(log["events"])
        log["events"] = log["events"][:MAX_EVENTS_OUT]
        return {"evidence_id": r["evidence_id"], "evidence_sha256": r["evidence_sha256"], "input_truncated": r["truncated"], "log": log}

    tools.register(ToolSpec("cloud.audit_log", "Cloud audit log parser", "1.0.0",
                            "Parses exported CloudTrail, GCP audit, Google Workspace, Okta, Entra ID sign-in/audit, Azure Activity and Microsoft 365 audit logs "
                            "(<=64 MiB) by CONTENT into one event shape. Offline only: no cloud API is contacted.", _IN, OUT, frozenset({"cloud.audit.analyze"}),
                            _guard(cloud_tool), permissions=frozenset({"evidence.open_for_analysis"}), evidence_params=("evidence_id",), timeout_s=180,
                            restrictions={"reads_content": True, "network": "none", "shell": False, "max_bytes": MAX_LOG}))


def _recs(lst, n=20):
    return sorted({e["record"] for e in lst})[:n]


def _span(lst):
    ts = sorted(e["time"] for e in lst if e["time"])
    return {"first_time": ts[0], "last_time": ts[-1]} if ts else {}


class CloudLogAgent(Agent):
    spec = AgentSpec("cloud.audit.agent", "Cloud & Identity Log Agent", "1.0.0",
                     "Analyses exported cloud, SaaS and identity audit logs with deterministic, record-referenced rules: password spray, brute force, "
                     "success after failures, sign-in without MFA, MFA fatigue, root use, audit logging changes, privilege grants and mail forwarding.",
                     (CapabilitySpec("cloud.audit.analyze", "Cloud, SaaS and identity audit-log indicators", _IN, SUM_OUT, timeout_s=240),),
                     frozenset({"tool.invoke:cloud.audit_log", "evidence.open_for_analysis"}))

    def __init__(self, tools: ToolRegistry) -> None:
        self._tools = tools

    def accepts(self, task: Task) -> None:
        st = self._tools.status("cloud.audit_log")
        if st["status"] not in (AVAILABLE, DEGRADED):
            raise TaskRejected(f"cloud.audit_log is {st['status']}: {st['detail']}", code="tool_unavailable")

    def run(self, ctx: ExecutionContext) -> Result:
        ev = ctx.inputs["evidence_id"]
        out = ctx.tools.invoke("cloud.audit_log", {"evidence_id": ev}).output
        log, sha = out["log"], out["evidence_sha256"]
        es = log["events"]
        self._ev, self._sha = ev, sha
        partial = out["input_truncated"] or log["truncated"] or log["events_total"] > len(es)
        signins = [e for e in es if e["category"] == "signin"]
        r = Result("partial" if partial else "ok", f"cloud audit log: {len(es)} event(s) from {', '.join(sorted(log['by_source']))}",
                   output={"counts": {"records": log["records"], "events": log["events_total"], "signins": len(signins), "not_json": log["not_json"],
                                      "unrecognised_records": log["unrecognised_records"], "by_source": log["by_source"], "container": log["container"]}},
                   evidence_refs=[EvidenceRef(ev, sha)])
        r.observation(f"Cloud audit log: {log['events_total']} event(s), {len(signins)} sign-in(s)", basis=[EvidenceRef(ev, sha)],
                      data={"by_source": log["by_source"], "container": log["container"], **_span(es),
                            "actors": len({e['actor'] for e in es if e['actor']}), "source_ips": len({e['ip'] for e in es if e['ip']})})
        self._signin_rules(r, signins, es)
        self._activity_rules(r, es)
        self._timeline(r, es)
        if log["not_json"]:
            r.warnings.append(f"{log['not_json']} line(s)/row(s) were not valid JSON and were not interpreted")
        if log["unrecognised_records"]:
            r.warnings.append(f"{log['unrecognised_records']} record(s) matched no supported log source and were not interpreted")
        nz = sum(1 for e in es if e["time_zone"] == "none")
        if nz:
            r.warnings.append(f"{nz} event time(s) carry no time zone; they are not placed on the timeline")
        if any(e["time_zone"] == "utc_documented" for e in es):
            r.warnings.append("Microsoft 365 CreationTime has no zone suffix; it is read as UTC because Microsoft documents it as UTC")
        if partial:
            r.warnings.append("the export was larger than the analysis limit: results cover only the part read")
        r.warnings.append("Offline analysis of an export: events missing from the export (filtered, sampled or outside its time range) cannot be seen")
        return r

    def _at(self, lst):
        recs = _recs(lst)
        return [EvidenceRef(self._ev, self._sha, f"record {recs[0]}" if len(recs) == 1 else f"records {', '.join(map(str, recs[:10]))}{' …' if len(recs) > 10 else ''}")]

    def _signin_rules(self, r: Result, ss: list, es: list) -> None:
        fails = [e for e in ss if e["outcome"] == "failure"]
        by_ip: dict = {}
        for e in fails:
            if e["ip"]:
                by_ip.setdefault(e["ip"], []).append(e)
        for ip, lst in sorted(by_ip.items()):
            actors = sorted({e["actor"] for e in lst if e["actor"]})
            if len(actors) >= SPRAY_ACTORS:
                r.finding(f"Password spray pattern: {len(actors)} accounts failed to sign in from {ip}", basis=self._at(lst), severity="high", confidence=0.8,
                          detail=f"{len(lst)} failed sign-in(s) against {len(actors)} distinct accounts from one address. Shared egress addresses (VPN, proxy, NAT) "
                                 "can produce the same pattern.", data={"rule": "cloud_password_spray", "ip": ip, "accounts": actors[:25], "failures": len(lst),
                                                                        "records": _recs(lst), **_span(lst)})
            per_actor: dict = {}
            for e in lst:
                per_actor.setdefault(e["actor"], []).append(e)
            for actor, al in sorted(per_actor.items()):
                if actor and len(al) >= BRUTE_FAILS:
                    r.finding(f"Repeated failed sign-ins for {actor} from {ip} ({len(al)})", basis=self._at(al), severity="medium", confidence=0.75,
                              detail="Many failures against one account from one address.", data={"rule": "cloud_brute_force", "ip": ip, "account": actor,
                                                                                                  "failures": len(al), "records": _recs(al), **_span(al)})
        for ip, lst in sorted(by_ip.items()):
            if len(lst) < SUCCESS_AFTER:
                continue
            last_fail = max((e["time"] for e in lst if e["time"]), default=None)
            ok = [e for e in ss if e["ip"] == ip and e["outcome"] == "success" and e["time"] and last_fail and e["time"] >= last_fail[:19]]
            if ok:
                r.finding(f"Successful sign-in from {ip} after {len(lst)} failures from the same address", basis=self._at(lst[-5:] + ok[:5]), severity="high",
                          confidence=0.8, detail=f"Account(s) that then signed in: {', '.join(sorted({e['actor'] for e in ok})[:10])}. A user mistyping a password "
                                                 "produces the same pattern with few failures; the threshold here is "
                                                 f"{SUCCESS_AFTER}.", data={"rule": "cloud_success_after_failures", "ip": ip, "failures": len(lst),
                                                                           "accounts": sorted({e["actor"] for e in ok})[:25], "records": _recs(lst[-10:] + ok)})
        nomfa = [e for e in ss if e["outcome"] == "success" and e["mfa"] is False]
        by_actor: dict = {}
        for e in nomfa:
            by_actor.setdefault(e["actor"], []).append(e)
        for actor, lst in sorted(by_actor.items())[:50]:
            r.finding(f"Successful sign-in without MFA: {actor or '(unknown account)'} ({len(lst)})", basis=self._at(lst), severity="medium", confidence=0.85,
                      detail="The log records single-factor authentication for these sign-ins. Whether MFA was required by policy is not visible in the log.",
                      data={"rule": "cloud_signin_no_mfa", "account": actor, "count": len(lst), "ips": sorted({e['ip'] for e in lst if e['ip']})[:10],
                            "records": _recs(lst), **_span(lst)})
        fat: dict = {}
        for e in es:
            if (e["source"] == "okta_system" and e["action"] in FATIGUE_OKTA and e["outcome"] == "failure") or \
               (e["source"] == "entra_signin" and str(e.get("error_code")) in ("500121", "50074") and e["outcome"] == "failure"):
                fat.setdefault(e["actor"] or e["target"], []).append(e)
        for actor, lst in sorted(fat.items()):
            if len(lst) >= FATIGUE_PUSHES:
                r.finding(f"MFA fatigue pattern: {len(lst)} failed or denied MFA prompts for {actor}", basis=self._at(lst), severity="high", confidence=0.7,
                          detail="Repeated denied or unanswered multi-factor prompts can indicate an attacker who holds the password.",
                          data={"rule": "cloud_mfa_fatigue", "account": actor, "count": len(lst), "records": _recs(lst), **_span(lst)})

    def _activity_rules(self, r: Result, es: list) -> None:
        root = [e for e in es if e["source"] == "aws_cloudtrail" and e["actor_type"] == "Root" and e["action"] not in ("ConsoleLogin",) or
                e["source"] == "aws_cloudtrail" and e["actor_type"] == "Root" and e["action"] == "ConsoleLogin" and e["outcome"] == "success"]
        if root:
            r.finding(f"AWS root account used ({len(root)} event(s))", basis=self._at(root), severity="high", confidence=0.9,
                      detail="AWS recommends against routine use of the root user. Actions: " + ", ".join(sorted({e['action'] for e in root})[:15]),
                      data={"rule": "cloud_aws_root_activity", "count": len(root), "actions": sorted({e["action"] for e in root})[:30],
                            "ips": sorted({e["ip"] for e in root if e["ip"]})[:10], "records": _recs(root), **_span(root)})
        off = [e for e in es if e["action"] in LOGGING_OFF.get(e["source"], ()) and e["outcome"] != "failure"]
        if off:
            r.finding(f"Audit logging changed or disabled ({len(off)} event(s))", basis=self._at(off), severity="high", confidence=0.85,
                      detail="Actions: " + ", ".join(sorted({e['action'] for e in off})) + ". Some of these (UpdateTrail, PutEventSelectors, UpdateSink) are also "
                             "routine configuration changes; review the parameters.",
                      data={"rule": "cloud_logging_disabled", "actions": sorted({e["action"] for e in off}), "actors": sorted({e["actor"] for e in off})[:10],
                            "targets": sorted({e["target"] for e in off if e["target"]})[:10], "records": _recs(off), **_span(off)})
        priv = []
        for e in es:
            acts = PRIV.get(e["source"], ())
            if e["outcome"] == "failure":
                continue
            if e["action"] in acts or (e["source"] == "gcp_audit" and e["action"].endswith(".SetIamPolicy")):
                priv.append(e)
        if priv:
            admin = [e for e in priv if "AdministratorAccess" in e["params"].get("policyArn", "") or "admin" in e["params"].get("ROLE_NAME", "").lower()
                     or "Administrator" in e["target"]]
            r.finding(f"Privilege, credential or persistence changes ({len(priv)} event(s))", basis=self._at(priv), severity="high" if admin else "medium",
                      confidence=0.8, detail="Actions: " + ", ".join(sorted({e['action'] for e in priv})[:20]) + ". Legitimate administration produces the same "
                                             "events; check them against change records." + (f" {len(admin)} grant(s) involve an administrator role or policy." if admin else ""),
                      data={"rule": "cloud_privilege_change", "actions": sorted({e["action"] for e in priv})[:30], "actors": sorted({e["actor"] for e in priv})[:15],
                            "targets": sorted({e["target"] for e in priv if e["target"]})[:15], "admin_grants": len(admin), "records": _recs(priv), **_span(priv)})
        fwd = []
        for e in es:
            if e["source"] != "m365_audit" or e["outcome"] == "failure":
                continue
            if e["action"] in ("New-InboxRule", "Set-InboxRule", "UpdateInboxRules") and any(k in e["params"] for k in ("ForwardTo", "ForwardAsAttachmentTo", "RedirectTo")):
                fwd.append(e)
            elif e["action"] == "Set-Mailbox" and any(e["params"].get(k) for k in ("ForwardingSmtpAddress", "ForwardingAddress")):
                fwd.append(e)
        if fwd:
            dests = sorted({v for e in fwd for k, v in e["params"].items() if k in CL._FWD and v})[:15]
            r.finding(f"Mail forwarding configured ({len(fwd)} event(s))", basis=self._at(fwd), severity="high", confidence=0.85,
                      detail="Forwarding or redirect rules send copies of mail elsewhere; a common step after mailbox compromise. Destinations: " + ", ".join(dests),
                      data={"rule": "cloud_mail_forwarding", "destinations": dests, "mailboxes": sorted({e["actor"] for e in fwd})[:15], "records": _recs(fwd),
                            **_span(fwd)})
        den: dict = {}
        for e in es:
            if e["error"] and any(e["error"].startswith(d) for d in DENIED):
                den.setdefault(e["actor"], []).append(e)
        for actor, lst in sorted(den.items()):
            if len(lst) >= DENIED_BURST:
                r.finding(f"{len(lst)} access-denied errors for {actor or '(unknown principal)'}", basis=self._at(lst), severity="low", confidence=0.6,
                          detail="Bursts of denied calls can indicate permission discovery with stolen credentials, or a misconfigured application.",
                          data={"rule": "cloud_access_denied_burst", "principal": actor, "count": len(lst), "actions": sorted({e["action"] for e in lst})[:20],
                                "records": _recs(lst), **_span(lst)})

    def _timeline(self, r: Result, es: list) -> None:
        def kind(e):
            if e["category"] == "signin":
                return "cloud.signin"
            if e["action"] in LOGGING_OFF.get(e["source"], ()):
                return "cloud.logging_change"
            if e["action"] in PRIV.get(e["source"], ()) or (e["source"] == "gcp_audit" and e["action"].endswith(".SetIamPolicy")):
                return "cloud.privilege_change"
            if e["source"] == "m365_audit" and e["action"] in ("New-InboxRule", "Set-InboxRule", "UpdateInboxRules", "Set-Mailbox") and \
                    any(e["params"].get(k) for k in CL._FWD):
                return "cloud.mail_forwarding"
            if e["source"] == "aws_cloudtrail" and e["actor_type"] == "Root":
                return "cloud.root_activity"
            return None
        n = 0
        for e in es:
            k = kind(e)
            if k is None or e["time"] is None or e["time_zone"] in ("none", "missing") or n >= MAX_TIMELINE:
                continue
            desc = f"{e['source']}: {e['action']} by {e['actor'] or '?'}" + (f" from {e['ip']}" if e["ip"] else "") + (f" ({e['outcome']})" if e["outcome"] != "unknown" else "")
            try:
                r.timeline_event(k, desc[:400], e["time"], ts_kind="iso", basis=self._at([e]), source_field=f"{e['source']}:record:{e['record']}",
                                 assume_utc=e["time_zone"] == "utc_documented",
                                 data={"provider": e["source"], "action": e["action"], "actor": e["actor"], "ip": e["ip"], "outcome": e["outcome"],
                                       "mfa": e["mfa"], "error": e["error"], "target": e["target"], "service": e["service"]})
                n += 1
            except ValidationError:
                pass
