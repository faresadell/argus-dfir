"""The endpoint table. Each handler maps one HTTP operation onto ONE `EvidenceService` call and serialises the result
through an allowlist model. No authorization decision is made here: the service decides (roles, case membership,
integrity gates, audit). The table also drives routing, rate-limit classes and the OpenAPI document."""
from __future__ import annotations

import hashlib as _hashlib
import threading
from dataclasses import dataclass
from typing import Any, Callable, Optional

from starlette.responses import Response

from argus_core.auth import Permission
from argus_core.graph.view import EPISTEMIC, membership_epistemic
from argus_core.errors import AuthenticationError, AuthorizationError, ValidationError

from . import schemas as S


class ApiError(Exception):
    def __init__(self, status: int, code: str, message: str, headers: Optional[dict] = None) -> None:
        super().__init__(message)
        self.status, self.code, self.message, self.headers = status, code, message, headers or {}


@dataclass
class Ctx:
    api: Any                      # the Api instance (service, settings, limiter, jobs)
    principal: Any                # authenticated Principal or None
    params: dict
    query: dict
    body: Any = None              # validated request model
    upload_path: Optional[str] = None
    client_ip: str = "unknown"
    endpoint: Any = None          # the authenticated endpoint (agent routes only)

    @property
    def svc(self):
        return self.api.svc


@dataclass(frozen=True)
class Endpoint:
    method: str
    path: str
    op: str
    summary: str
    tag: str
    handler: Callable[[Ctx], Any]
    auth: bool = True
    body: Optional[type] = None
    upload: bool = False
    status: int = 200
    response: Optional[type] = None
    is_list: bool = False
    rate: Optional[str] = None                 # login | sensitive
    query: tuple = ()                          # ((name, description), ...)
    precheck: Optional[tuple] = None           # (Permission, kind, path-param) checked BEFORE reading a body/queueing
    description: str = ""
    download: Optional[dict] = None
    agent: bool = False                        # authenticated by an endpoint credential (aep_...), never by a user session


def _list(model, items):
    return [model.model_validate(i).model_dump(mode="json") for i in items]


def _one(model, item):
    return model.model_validate(item).model_dump(mode="json")


# ---- threat hunting -------------------------------------------------------------------------------------------------------------
def h_hunt_library(c: Ctx):
    return _list(S.LibraryHuntOut, c.svc.hunt_library(c.principal))


def h_ioc_set_import(c: Ctx):
    b = c.body
    return _one(S.IocSetOut, c.svc.import_ioc_set(c.principal, c.params["case_id"], b.name, b.format, b.content))


def h_ioc_sets(c: Ctx):
    return _list(S.IocSetOut, c.svc.list_ioc_sets(c.principal, c.params["case_id"]))


def h_ioc_set_get(c: Ctx):
    return _one(S.IocSetOut, c.svc.get_ioc_set(c.principal, c.params["set_id"]))


def h_hunt_create(c: Ctx):
    b = c.body
    return _one(S.HuntOut, c.svc.create_hunt(c.principal, c.params["case_id"], b.title, b.kind, b.hypothesis, library_id=b.library_id,
                                             query=b.query, ioc_set_id=b.ioc_set_id, attack=b.attack))


def h_hunts_case(c: Ctx):
    return _list(S.HuntOut, c.svc.list_case_hunts(c.principal, c.params["case_id"]))


def h_hunts_mine(c: Ctx):
    return _list(S.HuntOut, c.svc.list_my_hunts(c.principal))


def h_hunt_get(c: Ctx):
    return _one(S.HuntOut, c.svc.get_hunt(c.principal, c.params["hunt_id"]))


def h_hunt_run(c: Ctx):
    return _one(S.HuntRunOut, c.svc.run_hunt(c.principal, c.params["hunt_id"]))


def h_hunt_runs(c: Ctx):
    return _list(S.HuntRunOut, c.svc.list_hunt_runs(c.principal, c.params["hunt_id"]))


def h_hunt_run_get(c: Ctx):
    return _one(S.HuntRunOut, c.svc.get_hunt_run(c.principal, c.params["run_id"]))


def h_hunt_note(c: Ctx):
    return _one(S.HuntOut, c.svc.add_hunt_note(c.principal, c.params["hunt_id"], c.body.text))


def h_hunt_conclude(c: Ctx):
    return _one(S.HuntOut, c.svc.conclude_hunt(c.principal, c.params["hunt_id"], c.body.conclusion, c.body.note))


def h_hunt_reopen(c: Ctx):
    return _one(S.HuntOut, c.svc.reopen_hunt(c.principal, c.params["hunt_id"], c.body.note))


def h_hunt_escalate(c: Ctx):
    b = c.body
    return _one(S.HuntOut, c.svc.escalate_hunt(c.principal, c.params["hunt_id"], b.severity, b.priority, b.summary))


def h_attack_coverage(c: Ctx):
    return _one(S.AttackCoverageOut, c.svc.attack_coverage(c.principal, c.params["case_id"]))


# ---- endpoints and governed collection ---------------------------------------------------------------------------------------------
def h_collection_profiles(c: Ctx):
    return _list(S.CollectionProfileOut, c.svc.collection_profiles(c.principal))


def h_enroll_token_create(c: Ctx):
    return _one(S.EnrollmentTokenOut, c.svc.create_enrollment_token(c.principal, c.body.label, c.body.ttl_hours))


def h_enroll_tokens(c: Ctx):
    return _list(S.EnrollmentTokenOut, c.svc.list_enrollment_tokens(c.principal))


def h_enroll_token_revoke(c: Ctx):
    return _one(S.EnrollmentTokenOut, c.svc.revoke_enrollment_token(c.principal, c.params["token_id"]))


def h_endpoints(c: Ctx):
    return _list(S.EndpointOut, c.svc.list_endpoints(c.principal))


def h_endpoint_get(c: Ctx):
    return _one(S.EndpointOut, c.svc.get_endpoint(c.principal, c.params["endpoint_id"]))


def h_endpoint_revoke(c: Ctx):
    return _one(S.EndpointOut, c.svc.revoke_endpoint(c.principal, c.params["endpoint_id"], c.body.reason))


def h_collection_request(c: Ctx):
    b = c.body
    return _one(S.CollectionOut, c.svc.request_collection(c.principal, c.params["case_id"], b.endpoint_id, b.profile_id, b.reason))


def h_collections_case(c: Ctx):
    return _list(S.CollectionOut, c.svc.list_case_collections(c.principal, c.params["case_id"]))


def h_collections_mine(c: Ctx):
    return _list(S.CollectionOut, c.svc.list_my_collections(c.principal))


def h_collection_get(c: Ctx):
    return _one(S.CollectionOut, c.svc.get_collection(c.principal, c.params["job_id"]))


def h_collection_decision(c: Ctx):
    return _one(S.CollectionOut, c.svc.decide_collection(c.principal, c.params["job_id"], c.body.decision, c.body.note))


def h_collection_cancel(c: Ctx):
    return _one(S.CollectionOut, c.svc.cancel_collection(c.principal, c.params["job_id"], c.body.note))


def h_agent_enroll(c: Ctx):
    b = c.body
    return _one(S.AgentEnrollOut, c.svc.enroll_endpoint(b.token, b.hostname, b.os, b.arch, b.agent_version))


def h_agent_heartbeat(c: Ctx):
    return _one(S.AgentHeartbeatOut, c.svc.endpoint_heartbeat(c.endpoint, c.body.agent_version, c.body.info))


def h_agent_jobs(c: Ctx):
    return _list(S.AgentJobOut, c.svc.endpoint_jobs(c.endpoint))


def h_agent_upload(c: Ctx):
    q = c.query
    if not q.get("path"):
        raise ApiError(422, "validation_error", "path is required")
    return _one(S.AgentUploadOut, c.svc.endpoint_upload(c.endpoint, c.params["job_id"], q["path"], q.get("declared_sha256"), c.upload_path,
                                                        mtime=q.get("mtime")))


def h_agent_complete(c: Ctx):
    m = c.body.model_dump(exclude_none=True)
    return _one(S.AgentCompleteOut, c.svc.endpoint_complete(c.endpoint, c.params["job_id"], m))


# ---- legal hold, retention, disposal ------------------------------------------------------------------------------------------------
def h_retention(c: Ctx):
    return _one(S.RetentionOverviewOut, c.svc.retention_overview(c.principal))


def h_legal_hold_get(c: Ctx):
    return _one(S.LegalHoldOut, c.svc.legal_hold(c.principal, c.params["case_id"]))


def h_legal_hold_set(c: Ctx):
    b = c.body
    return _one(S.LegalHoldOut, c.svc.set_legal_hold(c.principal, c.params["case_id"], b.action, b.reason, b.matter_ref))


def h_disposal_request(c: Ctx):
    return _one(S.DisposalOut, c.svc.request_disposal(c.principal, c.params["case_id"], c.body.reason))


def h_disposals(c: Ctx):
    return _list(S.DisposalOut, c.svc.list_disposals(c.principal))


def h_disposal_get(c: Ctx):
    return _one(S.DisposalOut, c.svc.get_disposal(c.principal, c.params["request_id"]))


def h_disposal_decision(c: Ctx):
    return _one(S.DisposalOut, c.svc.decide_disposal(c.principal, c.params["request_id"], c.body.decision, c.body.note))


def h_disposal_execute(c: Ctx):
    return _one(S.DisposalOut, c.svc.execute_disposal(c.principal, c.params["request_id"]))


# ---- health / meta ---------------------------------------------------------------------------------------------------
def h_healthz(c: Ctx):
    return {"status": "ok"}


def h_readyz(c: Ctx):
    try:
        c.svc.repo.has_case_access("readyz", "readyz")  # one cheap query: the database answers and the schema exists
    except Exception:  # noqa: BLE001 - details are never disclosed
        raise ApiError(503, "not_ready", "the service is not ready")
    return {"status": "ready"}


def h_openapi(c: Ctx):
    from .openapi import build_openapi
    return build_openapi(c.api.endpoints, c.api.settings)


def h_tools(c: Ctx):
    is_admin = "admin" in {r.value for r in c.principal.roles}
    rows = []
    for r in c.svc.tool_status():
        r = dict(r)
        if not is_admin:
            r.pop("reason", None)  # error text can name server paths
        rows.append(r)
    return [S.ToolOut.model_validate(r).model_dump(mode="json", exclude_none=True) for r in rows]


def h_capabilities(c: Ctx):
    """Registry state + capabilities. HTTP 200 even when the registry is unavailable (then `capabilities` is empty and `registry.problems` says
    why): the registry is advisory and its absence must not take investigation functions down. Errors unrelated to the registry still propagate."""
    from argus_core.analysis import capabilities
    v = capabilities.load()
    return S.CapabilitiesOut.model_validate({"registry": v.as_dict(), "capabilities": v.capabilities}).model_dump(mode="json")


# ---- authentication -----------------------------------------------------------------------------------------------
def h_login(c: Ctx):
    s = c.api.settings
    retry = c.api.limiter.check("login-user", c.body.username.strip().lower(), s.rate_login_user_per_min)
    if retry:
        raise ApiError(429, "rate_limited", "too many attempts, slow down", {"Retry-After": str(retry)})
    if not c.api.login_slots.acquire(timeout=2):
        raise ApiError(503, "busy", "the server is busy, retry shortly", {"Retry-After": "2"})
    from argus_core.session_auth import SecondFactorRequired
    try:
        res = c.svc.authenticator.login(c.body.username, c.body.password, c.body.otp)
    except SecondFactorRequired:
        raise ApiError(401, "mfa_required", "enter the code from your authenticator app or a recovery code")
    except (AuthenticationError, ValidationError):
        raise ApiError(401, "invalid_credentials", "invalid credentials")
    finally:
        c.api.login_slots.release()
    return _login_out(res)


def _login_out(res):
    return S.LoginOut(token=res.token, expires_at=res.expires_at,
                      user=S.UserOut(subject_id=res.principal.subject_id, username=res.principal.username,
                                     roles=sorted(r.value for r in res.principal.roles))).model_dump(mode="json")


# ---- second factor and single sign-on (docs/MFA_SSO.md) ----------------------------------------------------------------------------
def h_mfa_status(c: Ctx):
    return _one(S.MfaStatusOut, c.svc.mfa_status(c.principal))


def h_mfa_enroll(c: Ctx):
    return S.MfaEnrollOut(**c.svc.mfa_enroll(c.principal, c.body.password)).model_dump(mode="json")


def h_mfa_activate(c: Ctx):
    return S.MfaActivateOut(**c.svc.mfa_activate(c.principal, c.body.code)).model_dump(mode="json")


def h_mfa_disable(c: Ctx):
    c.svc.mfa_disable(c.principal, c.body.password, c.body.code)


def h_user_mfa_reset(c: Ctx):
    c.svc.admin_mfa_reset(c.principal, c.params["subject_id"])


def h_identities(c: Ctx):
    return _list(S.ExternalIdentityOut, c.svc.list_external_identities(c.principal, c.params["subject_id"]))


def h_identity_link(c: Ctx):
    return _one(S.ExternalIdentityOut, c.svc.link_external_identity(c.principal, c.params["subject_id"], c.body.external_subject, c.body.issuer))


def h_identity_unlink(c: Ctx):
    c.svc.unlink_external_identity(c.principal, c.params["identity_id"])


def h_oidc_config(c: Ctx):
    return _one(S.OidcConfigOut, c.svc.oidc_public_config())


def h_oidc_start(c: Ctx):
    try:
        return S.OidcStartOut(**c.svc.oidc_start()).model_dump(mode="json")
    except AuthenticationError as e:
        raise ApiError(502, "sso_unavailable", str(e))


def h_oidc_callback(c: Ctx):
    if not c.api.login_slots.acquire(timeout=2):
        raise ApiError(503, "busy", "the server is busy, retry shortly", {"Retry-After": "2"})
    try:
        res = c.svc.oidc_finish(c.body.code, c.body.state)
    except AuthenticationError as e:
        raise ApiError(401, "sso_failed", str(e))
    finally:
        c.api.login_slots.release()
    return _login_out(res)


def h_logout(c: Ctx):
    c.svc.logout(c.principal)


def h_session(c: Ctx):
    return _one(S.UserOut, c.svc.whoami(c.principal))


def h_password(c: Ctx):
    c.svc.change_password(c.principal, c.body.old_password, c.body.new_password)


# ---- accounts (admin) --------------------------------------------------------------------------------------------------
def h_users(c: Ctx):
    return _list(S.UserOut, c.svc.list_users(c.principal))


def h_user_create(c: Ctx):
    return _one(S.UserOut, c.svc.create_user(c.principal, c.body.username, c.body.password, c.body.role))


def h_user_role(c: Ctx):
    c.svc.set_user_role(c.principal, c.params["subject_id"], c.body.role)


def h_user_disable(c: Ctx):
    c.svc.set_user_disabled(c.principal, c.params["subject_id"], True)


def h_user_enable(c: Ctx):
    c.svc.set_user_disabled(c.principal, c.params["subject_id"], False)


def h_user_revoke(c: Ctx):
    c.svc.revoke_user_sessions(c.principal, c.params["subject_id"])


def h_user_reset(c: Ctx):
    c.svc.reset_user_password(c.principal, c.params["subject_id"], c.body.new_password)


# ---- cases ---------------------------------------------------------------------------------------------------------------
def h_ai_settings(c: Ctx):
    return _one(S.AiSettingsOut, c.svc.ai_settings(c.principal))


def h_configure_ai(c: Ctx):
    return _one(S.AiSettingsOut, c.svc.configure_ai(c.principal, c.body.provider, c.body.model,
                                                   c.body.api_key.get_secret_value() if c.body.api_key else ""))


def h_license(c: Ctx):
    return _one(S.LicenseStatusOut, c.svc.license_status(c.principal))


def h_license_install(c: Ctx):
    return _one(S.LicenseStatusOut, c.svc.install_license(c.principal, c.body.document))


def h_export_status(c: Ctx):
    return _one(S.ExportStatusOut, c.svc.export_status())


def h_case_export(c: Ctx):
    out = c.svc.export_case(c.principal, c.params["case_id"])
    return Response(content=out["bundle"], media_type="application/zip", headers={
        "Content-Disposition": f'attachment; filename="{out["filename"]}"',
        "X-Manifest-SHA256": out["manifest_sha256"], "X-Signing-Key-Fingerprint": out["fingerprint_sha256"]})


def h_support_bundle(c: Ctx):
    return _one(S.SupportBundleOut, c.svc.support_bundle(c.principal))


def h_playbooks(c: Ctx):
    return _list(S.PlaybookOut, c.svc.list_playbooks(c.principal))


def h_incidents_mine(c: Ctx):
    return _list(S.IncidentOut, c.svc.list_my_incidents(c.principal))


def h_incidents_case(c: Ctx):
    return _list(S.IncidentOut, c.svc.list_case_incidents(c.principal, c.params["case_id"]))


def h_incident_create(c: Ctx):
    b = c.body
    return _one(S.IncidentOut, c.svc.create_incident(c.principal, c.params["case_id"], b.title, b.category, b.severity, b.priority, b.summary,
                                                     b.detected_at))


def h_incident_get(c: Ctx):
    return _one(S.IncidentOut, c.svc.get_incident(c.principal, c.params["incident_id"]))


def h_incident_update(c: Ctx):
    b = c.body
    return _one(S.IncidentOut, c.svc.update_incident(c.principal, c.params["incident_id"], status=b.status, severity=b.severity,
                                                     priority=b.priority, assignee=b.assignee, note=b.note))


def h_incident_playbook(c: Ctx):
    return _one(S.IncidentOut, c.svc.apply_playbook(c.principal, c.params["incident_id"], c.body.playbook_id))


def h_incident_task_add(c: Ctx):
    b = c.body
    return _one(S.IncidentOut, c.svc.add_incident_task(c.principal, c.params["incident_id"], b.title, b.phase, b.kind, b.guidance))


def h_incident_lesson(c: Ctx):
    return _one(S.IncidentOut, c.svc.add_lesson(c.principal, c.params["incident_id"], c.body.kind, c.body.text))


def h_incident_timeline(c: Ctx):
    return _list(S.IncidentTimelineItemOut, c.svc.incident_timeline(c.principal, c.params["incident_id"]))


def h_incident_report(c: Ctx):
    fmt = c.query.get("format", "json")
    if fmt not in ("json", "html"):
        raise ValidationError("format must be json or html")
    rep = c.svc.incident_report(c.principal, c.params["incident_id"])
    if fmt == "json":
        return rep
    from argus_core.incidents import report_html
    body = report_html(rep).encode("utf-8")
    return Response(content=body, media_type="text/html; charset=utf-8", headers={
        "Content-Disposition": f'attachment; filename="argus-incident-{c.params["incident_id"]}.html"',
        "X-Report-SHA256": _hashlib.sha256(body).hexdigest()})


def h_task_event(c: Ctx):
    b = c.body
    return _one(S.IncidentTaskOut, c.svc.update_incident_task(c.principal, c.params["task_id"], b.kind, status=b.status, note=b.note,
                                                              link_kind=b.link_kind, link_id=b.link_id))


def h_task_decision(c: Ctx):
    return _one(S.IncidentTaskOut, c.svc.decide_incident_task(c.principal, c.params["task_id"], c.body.decision, c.body.note))


def h_cases(c: Ctx):
    return _list(S.CaseStateOut, c.svc.list_case_states(c.principal))


def h_case_create(c: Ctx):
    return _one(S.CaseOut, c.svc.create_case(c.principal, c.body.name, c.body.description))


def h_case_get(c: Ctx):
    return _one(S.CaseDetailOut, c.svc.get_case_state(c.principal, c.params["case_id"]))


def h_case_update(c: Ctx):
    b = c.body
    return _one(S.CaseDetailOut, c.svc.update_case(c.principal, c.params["case_id"], status=b.status, name=b.name, description=b.description,
                                                   note=b.note))


def _seq_q(q: dict):
    v = q.get("before_seq")
    if v in (None, ""):
        return None
    if not _re.fullmatch(r"[1-9]\d{0,17}", v):
        raise ValidationError("before_seq must be a positive integer")
    return int(v)


def h_case_activity(c: Ctx):
    lim = _int_q(c.query, "limit", 100)
    steps = c.query.get("engine_steps", "show")
    if steps not in ("show", "hide"):
        raise ValidationError("engine_steps must be show or hide")
    return _list(S.AuditEventOut, c.svc.case_activity(c.principal, c.params["case_id"], lim, _seq_q(c.query), hide_engine_steps=steps == "hide"))


def h_audit_events(c: Ctx):
    q = c.query
    return _list(S.AuditEventOut, c.svc.list_audit_events(c.principal, _int_q(q, "limit", 100), _seq_q(q), q.get("action") or None,
                                                          q.get("object_type") or None, q.get("actor") or None))


def h_dashboard(c: Ctx):
    return S.DashboardOut.model_validate(c.svc.dashboard(c.principal)).model_dump(mode="json")


def h_members(c: Ctx):
    return {"case_id": c.params["case_id"], "members": c.svc.case_members(c.principal, c.params["case_id"])}


def h_member_add(c: Ctx):
    c.svc.grant_case_access(c.principal, c.params["case_id"], c.body.subject_id)


def h_member_remove(c: Ctx):
    c.svc.revoke_case_access(c.principal, c.params["case_id"], c.params["subject_id"])


# ---- evidence --------------------------------------------------------------------------------------------------------------
def h_evidence_upload(c: Ctx):
    q = c.query
    rec = c.svc.ingest(c.principal, c.params["case_id"], c.upload_path, original_filename=q.get("filename") or "unnamed",
                       source_description=q.get("source_description", ""), declared_sha256=q.get("declared_sha256"))
    item = _one(S.EvidenceOut, rec)
    if q.get("triage") != "full":
        return item
    # Preserve a successful acquisition even if the subsequent, independently authorized plan is refused.
    item.update(triage_status="unavailable", triage_request_id=None)
    if rec.state == "available":
        from argus_core.errors import QueueFullError, QuotaExceededError
        try:
            run = c.svc.submit_director(c.principal, c.params["case_id"], [rec.id], goal="full_triage", team_review=True,
                                        budget={"max_tasks": 78})
            item.update(triage_status="submitted", triage_request_id=run["id"])
        except (ValidationError, QueueFullError, QuotaExceededError, AuthorizationError):
            item["triage_status"] = "refused"
    return _one(S.EvidenceUploadOut, item)


def h_evidence_list(c: Ctx):
    return _list(S.EvidenceOut, c.svc.list_evidence(c.principal, c.params["case_id"]))


def h_evidence_get(c: Ctx):
    return _one(S.EvidenceOut, c.svc.get_evidence(c.principal, c.params["evidence_id"]))


def h_verify(c: Ctx):
    r = c.svc.verify(c.principal, c.params["evidence_id"], "manual")
    d = S.IntegrityOut.model_validate(r).model_dump(mode="json")
    if r.result in ("error", "missing"):
        d["detail"] = {"missing": "the stored evidence file was not found",
                       "error": "the stored evidence could not be read"}[r.result]  # no server paths or OS text
    return d


def h_custody(c: Ctx):
    return _list(S.CustodyEventOut, c.svc.custody_log(c.principal, c.params["evidence_id"]))


def h_custody_verify(c: Ctx):
    return _one(S.ChainReportOut, c.svc.verify_custody_chain(c.principal, c.params["evidence_id"]))


def h_audit_verify(c: Ctx):
    return _one(S.ChainReportOut, c.svc.verify_audit_chain(c.principal))


# ---- analysis ------------------------------------------------------------------------------------------------------------------
def h_analysis_create(c: Ctx):
    """Authorizes and enqueues. Nothing is executed in this process: a worker claims the job later."""
    return _job(c.svc.submit_analysis(c.principal, c.params["evidence_id"], c.body.tool, c.body.partition_artifact_id))


_TERMINAL = ("succeeded", "failed", "cancelled")


def _job(v):
    err = None
    if v.status == "failed":
        err = {"reason": str(v.detail.get("reason", "failed"))[:80]}
    return S.JobOut(id=v.job.id, evidence_id=v.job.evidence_id, tool=v.job.tool, profile=v.job.profile,
                    status=v.status, attempt=v.attempt, max_attempts=v.job.max_attempts, created_at=v.job.created_at,
                    updated_at=v.updated_at, finished_at=v.updated_at if v.status in _TERMINAL else None,
                    run_id=v.run_id, partition_artifact_id=v.job.partition_artifact_id, error=err).model_dump(mode="json")


def h_job_get(c: Ctx):
    return _job(c.svc.get_job(c.principal, c.params["job_id"]))


def h_job_cancel(c: Ctx):
    return _job(c.svc.cancel_job(c.principal, c.params["job_id"]))


def h_jobs_list(c: Ctx):
    return [_job(v) for v in c.svc.list_jobs(c.principal, c.params["evidence_id"])]


def h_runs(c: Ctx):
    return _list(S.RunOut, c.svc.list_runs(c.principal, c.params["evidence_id"]))


def h_observations(c: Ctx):
    q = c.query
    limit, offset = int(q.get("limit", 1000)), int(q.get("offset", 0))
    obs = c.svc.get_observations(c.principal, c.params["run_id"])
    page = obs[offset:offset + limit]
    return S.ObservationPage(items=[S.ObservationOut.of(o) for o in page], total=len(obs), limit=limit,
                             offset=offset).model_dump(mode="json")


# ---- findings --------------------------------------------------------------------------------------------------------------------
def h_finding_create(c: Ctx):
    b = c.body
    f = c.svc.create_finding(c.principal, c.params["case_id"], b.title, b.description, b.classification,
                             list(b.observation_ids))
    status = "hypothesis" if f.classification == "hypothesis" else "unreviewed"
    return S.FindingOut(finding=S.FindingBody.model_validate(f), status=status, reviews=[]).model_dump(mode="json")


def h_findings(c: Ctx):
    return [S.FindingOut(finding=S.FindingBody.model_validate(r["finding"]), status=r["status"],
                         reviews=[S.ReviewOut.model_validate(x) for x in r["reviews"]]).model_dump(mode="json")
            for r in c.svc.list_findings(c.principal, c.params["case_id"])]


def h_review(c: Ctx):
    st = c.svc.review_finding(c.principal, c.params["finding_id"], c.body.decision, c.body.comment)
    return {"finding_id": c.params["finding_id"], "status": st}


# ---- reports -------------------------------------------------------------------------------------------------------------------------
def _report(rp, with_content=False):
    d = S.ReportMetaOut.model_validate(rp).model_dump(mode="json")
    if with_content:
        import json
        d["content"] = json.loads(rp.content_json)
    return d


def h_report_create(c: Ctx):
    return _report(c.svc.generate_report(c.principal, c.params["case_id"]))


def h_reports(c: Ctx):
    return [_report(r) for r in c.svc.list_reports(c.principal, c.params["case_id"])]


def h_report_get(c: Ctx):
    return _report(c.svc.get_report(c.principal, c.params["report_id"]), True)


def h_report_download(c: Ctx):
    rid, fmt = c.params["report_id"], c.query.get("format", "json")
    rp = c.svc.get_report(c.principal, rid)
    if fmt == "pdf":
        data, mime, ext = c.svc.render_report_pdf(c.principal, rid), "application/pdf", "pdf"
    else:
        data, mime, ext = rp.content_json.encode("utf-8"), "application/json", "json"
    return Response(content=data, media_type=mime, headers={
        "Content-Disposition": f'attachment; filename="argus-report-{rid}.{ext}"',
        "X-Content-SHA256-Of-Record": rp.content_sha256})


# ---- evidence graph (Phase 8) ------------------------------------------------------------------------------------
import json as _json  # noqa: E402
import re as _re  # noqa: E402

_UTC_Q = _re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,6})?Z$")


def _greq(st):
    req, run = st["request"], st["run"]
    return S.GraphRequestOut(id=req.id, case_id=req.case_id, requested_at=req.requested_at, params=req.params, state=st["state"],
                             failed_attempts=st["failed_attempts"], run_id=run.id if run else None).model_dump(mode="json")


def _ent(e):
    return S.EntityOut(id=e.id, case_id=e.case_id, type=e.type, key=e.key, components=_json.loads(e.key_json)).model_dump(mode="json")


def h_graph_request(c: Ctx):
    params = {} if c.body.peer_window_seconds is None else {"peer_window_seconds": c.body.peer_window_seconds}
    return _greq(c.svc.request_graph(c.principal, c.params["case_id"], params))


def h_graph_request_get(c: Ctx):
    return _greq(c.svc.graph_request_status(c.principal, c.params["request_id"]))


def _history(c: Ctx) -> bool:
    v = c.query.get("include_history", "false")
    if v not in ("true", "false"):
        raise ValidationError("include_history must be true or false")
    return v == "true"


def _fr(c: Ctx, case_id: str):
    return c.svc.graph_freshness(c.principal, case_id)


def _vis(status: dict, history: bool) -> bool:
    return history or status["status"] in ("current", "stale")


def _run_out(fr, r):
    d = S.GraphRunOut.model_validate(r).model_dump(mode="json")
    d["freshness"] = fr.run(r) if r.status == "succeeded" else {"status": "failed", "reasons": []}
    return d


def h_graph_runs(c: Ctx):
    fr = _fr(c, c.params["case_id"])
    return [_run_out(fr, r) for r in c.svc.list_graph_runs(c.principal, c.params["case_id"])]


def h_graph_status(c: Ctx):
    case_id = c.params["case_id"]
    fr = _fr(c, case_id)
    counts: dict = {}
    def tally(kind, items):
        t = dict.fromkeys(("current", "stale", "superseded", "source_unavailable"), 0)
        for st in items:
            t[st["status"]] += 1
        counts[kind] = t
    arts = c.svc.list_artifacts(c.principal, case_id)
    tally("artifacts", [fr.artifact(a) for a in arts])
    tally("relationships", [fr.relationship(r) for r in c.svc.list_relationships(c.principal, case_id)])
    latest = fr.latest
    state = "not_computed" if latest is None else fr.latest_status["status"]
    return S.GraphStatusOut(case_id=case_id, state=state, latest_run=_run_out(fr, latest) if latest else None,
                            freshness=fr.latest_status, row_counts=counts).model_dump(mode="json")


def _art_out(fr, a):
    d = S.ArtifactOut.model_validate(a).model_dump(mode="json")
    d["freshness"] = fr.artifact(a)
    return d


def h_artifacts(c: Ctx):
    q = c.query
    limit, offset = int(q.get("limit", 1000)), int(q.get("offset", 0))
    history = _history(c)
    fr = _fr(c, c.params["case_id"])
    arts = [a for a in c.svc.list_artifacts(c.principal, c.params["case_id"], q.get("type") or None, q.get("evidence_id") or None)
            if _vis(fr.artifact(a), history)]
    return S.ArtifactPage(items=[S.ArtifactOut.model_validate(_art_out(fr, a)) for a in arts[offset:offset + limit]], total=len(arts),
                          limit=limit, offset=offset).model_dump(mode="json")


def h_artifact_get(c: Ctx):
    a = c.svc.get_artifact(c.principal, c.params["artifact_id"])
    return _art_out(_fr(c, a.case_id), a)


def h_artifact_provenance(c: Ctx):
    d = c.svc.artifact_provenance(c.principal, c.params["artifact_id"])
    run = d.get("run")
    if run and run.get("provenance"):               # infrastructure details (worker host, rootfs digest) stay out of the API
        run = {**run, "provenance": {k: v for k, v in run["provenance"].items() if k in ("job_id", "attempt", "backend")}}
    out = S.ArtifactProvenanceOut.model_validate({**d, "run": run}).model_dump(mode="json")
    out["freshness"] = _fr(c, d["case_id"]).artifact(c.svc.get_artifact(c.principal, c.params["artifact_id"]))
    return out


def _mem_out(fr, m):
    d = S.MembershipOut.model_validate(m).model_dump(mode="json")
    d["epistemic"] = membership_epistemic(m.rule_id)
    d["freshness"] = fr.membership(m)
    return d


def _rel_out(fr, r):
    d = S.RelationshipOut.model_validate(r).model_dump(mode="json")
    d["epistemic"] = EPISTEMIC[r.assurance]
    d["freshness"] = fr.relationship(r)
    return d


def _ent_out(fr, e, members):
    d = _ent(e)
    d["freshness"] = fr.entity(e, [m for m in members if m.entity_id == e.id])
    return d


def h_entities(c: Ctx):
    case_id, history = c.params["case_id"], _history(c)
    fr = _fr(c, case_id)
    members = c.svc.get_memberships(c.principal, case_id)
    out = [_ent_out(fr, e, members) for e in c.svc.list_entities(c.principal, case_id, c.query.get("type") or None)]
    return [e for e in out if _vis(e["freshness"], history)]


def h_entity_get(c: Ctx):
    d = c.svc.get_entity(c.principal, c.params["entity_id"])
    e = d["entity"]
    fr = _fr(c, e.case_id)
    return {"entity": _ent_out(fr, e, d["memberships"]), "memberships": [_mem_out(fr, m) for m in d["memberships"]],
            "relationships": [_rel_out(fr, r) for r in d["relationships"]]}


def h_relationships(c: Ctx):
    case_id, history = c.params["case_id"], _history(c)
    fr = _fr(c, case_id)
    out = [_rel_out(fr, r) for r in c.svc.list_relationships(c.principal, case_id, c.query.get("type") or None)]
    return [r for r in out if _vis(r["freshness"], history)]


def h_relationship_get(c: Ctx):
    d = c.svc.get_relationship(c.principal, c.params["relationship_id"])
    r = d["relationship"]
    fr = _fr(c, r.case_id)
    return {"relationship": _rel_out(fr, r), "supports": [_art_out(fr, a) for a in d["supports"]],
            "independent_sources": d["independent_sources"], "source_observation_ids": d["source_observation_ids"],
            "interpretation": d["interpretation"], "epistemic": d["epistemic"]}


def _int_q(q: dict, name: str, default: int) -> int:
    v = q.get(name)
    if v in (None, ""):
        return default
    if not _re.fullmatch(r"\d{1,7}", v):
        raise ValidationError(f"{name} must be a non-negative integer")
    return int(v)


def _cursor_q(q: dict, name: str):
    v = q.get(name)
    if v in (None, ""):
        return None
    if len(v) > 700 or not _re.fullmatch(r"[A-Za-z0-9_\-]+\.[0-9a-f]{16}", v):
        raise ValidationError(f"{name} is not a valid cursor")
    return v


def h_timeline(c: Ctx):
    q = c.query
    for k in ("start", "end"):
        if q.get(k) and not _UTC_Q.match(q[k]):
            raise ValidationError(f"{k} must be a UTC time like 2024-01-31T12:00:00Z")
    t = c.svc.graph_timeline(c.principal, c.params["case_id"], q.get("evidence_id") or None, q.get("start") or None, q.get("end") or None,
                             _history(c), _int_q(q, "limit", 200), _int_q(q, "offset", 0), _int_q(q, "undated_limit", 200),
                             _int_q(q, "undated_offset", 0), _cursor_q(q, "cursor"), _cursor_q(q, "undated_cursor"))
    return S.TimelineOut.model_validate(t).model_dump(mode="json")


# ---- agent & tool engine (Phase 23) --------------------------------------------------------------------------------
def h_engine_agents(c: Ctx):
    return _list(S.EngineAgentOut, c.svc.engine_list_agents(c.principal, c.query.get("capability") or None))


def h_engine_tools(c: Ctx):
    return _list(S.EngineToolOut, c.svc.engine_list_tools(c.principal, c.query.get("capability") or None))


def h_engine_tool_status(c: Ctx):
    return S.EngineToolStatusOut.model_validate(c.svc.engine_tool_status(c.principal, c.params["tool_id"])).model_dump(mode="json")


def h_engine_submit(c: Ctx):
    req = c.body.model_dump(exclude_unset=True)
    return S.EngineRequestOut.model_validate(c.svc.submit_engine_request(c.principal, c.params["case_id"], req)).model_dump(mode="json")


def h_director_goals(c: Ctx):
    return [S.DirectorGoalOut.model_validate(g).model_dump(mode="json") for g in c.svc.director_goals(c.principal)]


def h_director_preview(c: Ctx):
    options = c.body.model_dump(exclude_none=True)
    options["preserve_recovered"] = options.pop("preserve_recovered_files")
    return _one(S.DirectorPreviewOut, c.svc.preview_director(c.principal, c.params["case_id"], **options))


def h_director(c: Ctx):
    budget = c.body.budget.model_dump(exclude_none=True) if c.body.budget else None
    return S.EngineInvestigationOut.model_validate(c.svc.submit_director(c.principal, c.params["case_id"], list(c.body.evidence_ids), goal=c.body.goal,
                                                                         objective=c.body.objective, budget=budget, team_review=c.body.team_review,
                                                                         preserve_recovered=bool(c.body.preserve_recovered_files))).model_dump(mode="json")


def h_engine_verify(c: Ctx):
    return S.VerificationOut.model_validate(c.svc.engine_verify(c.principal, c.params["request_id"])).model_dump(mode="json")


def h_case_assistant(c: Ctx):
    from .local_chat import adapter
    result = c.svc.case_assistant(c.principal, c.params["case_id"], adapter=adapter, **c.body.model_dump())
    return S.AssistantOut.model_validate(result).model_dump(mode="json")


def h_engine_advise(c: Ctx):
    return S.AdviceOut.model_validate(c.svc.engine_advise(c.principal, c.params["request_id"])).model_dump(mode="json")


def h_director_progress(c: Ctx):
    return S.DirectorProgressOut.model_validate(c.svc.director_progress(c.principal, c.params["request_id"])).model_dump(mode="json")


def h_engine_investigate(c: Ctx):
    return S.EngineInvestigationOut.model_validate(c.svc.submit_investigation(c.principal, c.params["case_id"], list(c.body.evidence_ids), preserve_recovered=bool(c.body.preserve_recovered_files))).model_dump(mode="json")


def h_engine_report(c: Ctx):
    fmt = c.query.get("format", "json")
    data = c.svc.engine_report(c.principal, c.params["request_id"], fmt)
    if fmt == "json":
        return data
    data, sha = data
    mime, ext, stem = {"html": ("text/html; charset=utf-8", "html", "investigation"), "pdf": ("application/pdf", "pdf", "investigation"),
                       "timesketch": ("application/x-ndjson; charset=utf-8", "jsonl", "timeline-timesketch")}[fmt]
    return Response(content=data if fmt == "pdf" else data.encode("utf-8"), media_type=mime, headers={
        "Content-Disposition": f'attachment; filename="argus-{stem}-{c.params["request_id"]}.{ext}"', "X-Report-SHA256": sha})


def h_engine_finding_review(c: Ctx):
    b = c.body
    return c.svc.review_engine_finding(c.principal, c.params["request_id"], c.params["item_id"], b.decision, b.comment)


def h_engine_finding_reviews(c: Ctx):
    return c.svc.engine_finding_reviews(c.principal, c.params["request_id"])


def h_engine_requests(c: Ctx):
    return _list(S.EngineRequestListItemOut, c.svc.list_engine_requests(c.principal, c.params["case_id"], _int_q(c.query, "limit", 50)))


def h_engine_request_get(c: Ctx):
    return S.EngineRequestOut.model_validate(c.svc.get_engine_request(c.principal, c.params["request_id"])).model_dump(mode="json")


def h_engine_cancel(c: Ctx):
    return S.EngineRequestOut.model_validate(c.svc.cancel_engine_request(c.principal, c.params["request_id"])).model_dump(mode="json")


def h_engine_task_get(c: Ctx):
    return S.EngineTaskOut.model_validate(c.svc.get_engine_task(c.principal, c.params["task_id"])).model_dump(mode="json")


E = Endpoint
P = Permission
ENDPOINTS: list[Endpoint] = [
    E("GET", "/healthz", "healthz", "Liveness (no data, no auth)", "meta", h_healthz, auth=False, response=S.HealthOut),
    E("GET", "/readyz", "readyz", "Readiness: database reachable and schema present", "meta", h_readyz, auth=False,
      response=S.HealthOut),
    E("GET", "/v1/openapi.json", "openapi", "This OpenAPI document", "meta", h_openapi, auth=False),
    E("GET", "/v1/tools", "tools", "Tool catalog and REAL integration status", "tools", h_tools, response=S.ToolOut,
      is_list=True, description="`integrated` is true only when an adapter with execution, parsing and tests exists."),
    E("GET", "/v1/capabilities", "capabilities", "Capability Registry: evidence-derived status of each integrated analyzer capability",
      "tools", h_capabilities, response=S.CapabilitiesOut,
      description="Generated from recorded test evidence; never a certification. HTTP 200 with `capabilities: []` when the registry is missing, "
                  "unreadable or inconsistent (see `registry.state`/`registry.problems`)."),
    # authentication
    E("POST", "/v1/auth/login", "login", "Log in; returns a bearer token (shown once)", "auth", h_login, auth=False,
      body=S.LoginIn, response=S.LoginOut, rate="login"),
    E("GET", "/v1/auth/oidc/config", "oidc_config", "Whether single sign-on is configured, and the provider's display name", "auth", h_oidc_config,
      auth=False, response=S.OidcConfigOut),
    E("POST", "/v1/auth/oidc/start", "oidc_start", "Start an OpenID Connect sign-in; returns the provider URL to open", "auth", h_oidc_start,
      auth=False, response=S.OidcStartOut, rate="login"),
    E("POST", "/v1/auth/oidc/callback", "oidc_callback", "Finish an OpenID Connect sign-in with the provider's code and state", "auth",
      h_oidc_callback, auth=False, body=S.OidcCallbackIn, response=S.LoginOut, rate="login"),
    E("GET", "/v1/auth/mfa", "mfa_status", "Own second-factor status", "auth", h_mfa_status, response=S.MfaStatusOut),
    E("POST", "/v1/auth/mfa/enroll", "mfa_enroll", "Start TOTP enrolment (needs the password); returns the secret once", "auth", h_mfa_enroll,
      body=S.MfaEnrollIn, response=S.MfaEnrollOut, rate="sensitive"),
    E("POST", "/v1/auth/mfa/activate", "mfa_activate", "Confirm enrolment with a code; returns recovery codes once and ends all sessions",
      "auth", h_mfa_activate, body=S.MfaCodeIn, response=S.MfaActivateOut, rate="sensitive"),
    E("POST", "/v1/auth/mfa/disable", "mfa_disable", "Remove own second factor (password and a code); ends all sessions", "auth",
      h_mfa_disable, body=S.MfaDisableIn, status=204, rate="sensitive"),
    E("POST", "/v1/auth/logout", "logout", "Revoke the current session", "auth", h_logout, status=204),
    E("GET", "/v1/auth/session", "session", "Who am I (resolved server-side from the token)", "auth", h_session,
      response=S.UserOut),
    E("POST", "/v1/auth/password", "change_password", "Change own password; revokes all own sessions", "auth",
      h_password, body=S.PasswordChangeIn, status=204, rate="sensitive"),
    # accounts
    E("GET", "/v1/admin/ai", "ai_settings", "Read provider configuration without credentials (admin)", "engine",
      h_ai_settings, response=S.AiSettingsOut),
    E("POST", "/v1/admin/ai", "ai_configure", "Replace or disable a provider (admin)", "engine",
      h_configure_ai, body=S.AiSettingsIn, response=S.AiSettingsOut, rate="sensitive"),
    E("GET", "/v1/license", "license_status", "Licence state, plan, entitlements and usage (verified offline; never phones home)", "license",
      h_license, response=S.LicenseStatusOut),
    E("POST", "/v1/license", "license_install", "Install a vendor-signed licence (admin); the signature is verified before it is recorded",
      "license", h_license_install, body=S.LicenseInstallIn, response=S.LicenseStatusOut),
    E("GET", "/v1/export/status", "export_status", "Whether signed case export is configured, and the signing key's fingerprint", "reports",
      h_export_status, response=S.ExportStatusOut),
    E("POST", "/v1/cases/{case_id}/export", "case_export", "Signed export bundle of a case's records (members; ZIP, no evidence bytes; audited)",
      "reports", h_case_export, rate="sensitive", download={"application/zip": "Signed case export"}),
    E("POST", "/v1/support-bundle", "support_bundle", "Diagnostics for the vendor without evidence, case content or secrets (admin; audited)",
      "license", h_support_bundle, response=S.SupportBundleOut),
    E("GET", "/v1/playbooks", "playbooks", "Incident response playbooks shipped with this build (reviewed data, with SHA-256)", "incidents", h_playbooks,
      response=S.PlaybookOut, is_list=True),
    E("GET", "/v1/incidents", "incidents_mine", "Incidents of every case the caller is a member of (response queue)", "incidents", h_incidents_mine,
      response=S.IncidentOut, is_list=True),
    E("POST", "/v1/cases/{case_id}/incidents", "incident_create", "Open an incident in a case", "incidents", h_incident_create,
      body=S.IncidentCreateIn, status=201, response=S.IncidentOut),
    E("GET", "/v1/cases/{case_id}/incidents", "incidents_case", "Incidents of a case", "incidents", h_incidents_case, response=S.IncidentOut, is_list=True),
    E("GET", "/v1/incidents/{incident_id}", "incident_get", "An incident: current state, tasks, approvals, lessons and its append-only history",
      "incidents", h_incident_get, response=S.IncidentOut),
    E("POST", "/v1/incidents/{incident_id}/update", "incident_update", "Change status, severity, priority or assignee (appended; closing needs the review)",
      "incidents", h_incident_update, body=S.IncidentUpdateIn, response=S.IncidentOut, rate="sensitive"),
    E("POST", "/v1/incidents/{incident_id}/playbooks", "incident_playbook", "Apply a playbook: creates its response tasks in one transaction",
      "incidents", h_incident_playbook, body=S.PlaybookApplyIn, response=S.IncidentOut),
    E("POST", "/v1/incidents/{incident_id}/tasks", "incident_task_add", "Add a hand-made task (never an action on customer systems)",
      "incidents", h_incident_task_add, body=S.IncidentTaskIn, response=S.IncidentOut),
    E("POST", "/v1/incidents/{incident_id}/lessons", "incident_lesson", "Record a lesson learned or a follow-up (post-incident review)",
      "incidents", h_incident_lesson, body=S.LessonIn, response=S.IncidentOut),
    E("GET", "/v1/incidents/{incident_id}/timeline", "incident_timeline", "Response timeline in recording order (recorded times, not causation)",
      "incidents", h_incident_timeline, response=S.IncidentTimelineItemOut, is_list=True),
    E("GET", "/v1/incidents/{incident_id}/report", "incident_report", "Incident report built from recorded data (json or html)", "incidents",
      h_incident_report, query=(("format", "json (default) or html"),), rate="sensitive"),
    E("POST", "/v1/incident-tasks/{task_id}/events", "incident_task_event",
      "Task progress: status, note, link (same-case records only), approval request, execution, verification", "incidents", h_task_event,
      body=S.TaskEventIn, response=S.IncidentTaskOut, rate="sensitive"),
    E("POST", "/v1/incident-tasks/{task_id}/decision", "incident_task_decision",
      "Approve or reject an action (two-person rule: never the requester)", "incidents", h_task_decision, body=S.TaskDecisionIn,
      response=S.IncidentTaskOut, rate="sensitive"),
    E("GET", "/v1/hunt-library", "hunt_library", "Hunt library shipped with this build (validated hunts with ATT&CK ids and SHA-256)", "hunting",
      h_hunt_library, response=S.LibraryHuntOut, is_list=True),
    E("POST", "/v1/cases/{case_id}/ioc-sets", "ioc_set_import", "Import an IOC set (CSV, STIX 2.1 indicators, MISP event); unusable entries are listed",
      "hunting", h_ioc_set_import, body=S.IocSetIn, status=201, response=S.IocSetOut, rate="sensitive"),
    E("GET", "/v1/cases/{case_id}/ioc-sets", "ioc_sets", "IOC sets of a case", "hunting", h_ioc_sets, response=S.IocSetOut, is_list=True),
    E("GET", "/v1/ioc-sets/{set_id}", "ioc_set_get", "An IOC set with its indicators and unsupported entries", "hunting", h_ioc_set_get,
      response=S.IocSetOut),
    E("POST", "/v1/cases/{case_id}/hunts", "hunt_create", "Create a hunt from the library, a query or an IOC set (definition fixed at creation)",
      "hunting", h_hunt_create, body=S.HuntCreateIn, status=201, response=S.HuntOut),
    E("GET", "/v1/cases/{case_id}/hunts", "hunts_case", "Hunts of a case", "hunting", h_hunts_case, response=S.HuntOut, is_list=True),
    E("GET", "/v1/hunts", "hunts_mine", "Hunts of every case the caller is a member of", "hunting", h_hunts_mine, response=S.HuntOut, is_list=True),
    E("GET", "/v1/hunts/{hunt_id}", "hunt_get", "A hunt: definition, state, notes and last run", "hunting", h_hunt_get, response=S.HuntOut),
    E("POST", "/v1/hunts/{hunt_id}/runs", "hunt_run", "Run a hunt over the case's recorded data (no_data when the needed data is absent)",
      "hunting", h_hunt_run, status=201, response=S.HuntRunOut, rate="sensitive"),
    E("GET", "/v1/hunts/{hunt_id}/runs", "hunt_runs", "Runs of a hunt (summaries without matches)", "hunting", h_hunt_runs, response=S.HuntRunOut,
      is_list=True),
    E("GET", "/v1/hunt-runs/{run_id}", "hunt_run_get", "A hunt run with its matches, coverage and the data it examined", "hunting", h_hunt_run_get,
      response=S.HuntRunOut),
    E("POST", "/v1/hunts/{hunt_id}/notes", "hunt_note", "Add a note to a hunt", "hunting", h_hunt_note, body=S.HuntNoteIn, response=S.HuntOut),
    E("POST", "/v1/hunts/{hunt_id}/conclude", "hunt_conclude", "Conclude a hunt (confirmed, refuted, inconclusive) with a rationale; needs a run",
      "hunting", h_hunt_conclude, body=S.HuntConcludeIn, response=S.HuntOut),
    E("POST", "/v1/hunts/{hunt_id}/reopen", "hunt_reopen", "Reopen a concluded hunt, with a reason", "hunting", h_hunt_reopen, body=S.HuntReopenIn,
      response=S.HuntOut),
    E("POST", "/v1/hunts/{hunt_id}/escalate", "hunt_escalate", "Open an incident (category hunt) from a hunt and link it", "hunting",
      h_hunt_escalate, body=S.HuntEscalateIn, response=S.HuntOut, rate="sensitive"),
    E("GET", "/v1/cases/{case_id}/attack-coverage", "attack_coverage", "ATT&CK techniques hunted or detected in a case (absence is not evidence)",
      "hunting", h_attack_coverage, response=S.AttackCoverageOut),
    E("GET", "/v1/collection-profiles", "collection_profiles", "Reviewed collection profiles shipped with this build (file globs only; SHA-256 per file)",
      "endpoints", h_collection_profiles, response=S.CollectionProfileOut, is_list=True),
    E("POST", "/v1/endpoint-enrollment-tokens", "enrollment_token_create", "Create a single-use, expiring enrollment token (shown once; admin)",
      "endpoints", h_enroll_token_create, body=S.EnrollmentTokenIn, status=201, response=S.EnrollmentTokenOut, rate="sensitive"),
    E("GET", "/v1/endpoint-enrollment-tokens", "enrollment_tokens", "Enrollment tokens and their state (never the token; admin)", "endpoints",
      h_enroll_tokens, response=S.EnrollmentTokenOut, is_list=True),
    E("POST", "/v1/endpoint-enrollment-tokens/{token_id}/revoke", "enrollment_token_revoke", "Revoke an unused enrollment token (admin)", "endpoints",
      h_enroll_token_revoke, response=S.EnrollmentTokenOut, rate="sensitive"),
    E("GET", "/v1/endpoints", "endpoints_list", "Enrolled endpoints with their last heartbeat and status", "endpoints", h_endpoints,
      response=S.EndpointOut, is_list=True),
    E("GET", "/v1/endpoints/{endpoint_id}", "endpoints_get", "One endpoint", "endpoints", h_endpoint_get, response=S.EndpointOut),
    E("POST", "/v1/endpoints/{endpoint_id}/revoke", "endpoints_revoke", "Revoke an endpoint: its credential stops working at once (admin)",
      "endpoints", h_endpoint_revoke, body=S.EndpointRevokeIn, response=S.EndpointOut, rate="sensitive"),
    E("POST", "/v1/cases/{case_id}/collections", "collection_request",
      "Request a signed collection of one reviewed profile from an endpoint into a case (no commands, no free paths)", "endpoints",
      h_collection_request, body=S.CollectionRequestIn, status=201, response=S.CollectionOut, rate="sensitive"),
    E("GET", "/v1/cases/{case_id}/collections", "collections_case", "Collections of a case", "endpoints", h_collections_case,
      response=S.CollectionOut, is_list=True),
    E("GET", "/v1/collections", "collections_mine", "Collections of every case the caller is a member of", "endpoints", h_collections_mine,
      response=S.CollectionOut, is_list=True),
    E("GET", "/v1/collections/{job_id}", "collection_get", "A collection: state, files received (as evidence), manifest and events", "endpoints",
      h_collection_get, response=S.CollectionOut),
    E("POST", "/v1/collections/{job_id}/decision", "collection_decision",
      "Approve or reject a collection that needs approval (two-person rule; a rejection needs a note)", "endpoints", h_collection_decision,
      body=S.CollectionDecisionIn, response=S.CollectionOut, rate="sensitive"),
    E("POST", "/v1/collections/{job_id}/cancel", "collection_cancel", "Cancel a collection that has not finished, with a note", "endpoints",
      h_collection_cancel, body=S.CollectionCancelIn, response=S.CollectionOut, rate="sensitive"),
    E("POST", "/v1/agent/enroll", "agent_enroll", "Endpoint agent: enroll with a single-use token; returns the endpoint credential once",
      "agent", h_agent_enroll, auth=False, body=S.AgentEnrollIn, status=201, response=S.AgentEnrollOut, rate="login"),
    E("POST", "/v1/agent/heartbeat", "agent_heartbeat", "Endpoint agent: heartbeat", "agent", h_agent_heartbeat, auth=False, agent=True,
      body=S.AgentHeartbeatIn, response=S.AgentHeartbeatOut),
    E("GET", "/v1/agent/jobs", "agent_jobs", "Endpoint agent: signed collection jobs ready for this endpoint", "agent", h_agent_jobs, auth=False,
      agent=True, response=S.AgentJobOut, is_list=True),
    E("POST", "/v1/agent/jobs/{job_id}/artifacts", "agent_upload",
      "Endpoint agent: upload one collected file (octet-stream; the path must belong to the job's profile)", "agent", h_agent_upload, auth=False,
      agent=True, upload=True, status=201, response=S.AgentUploadOut,
      query=(("path", "logical path on the endpoint, forward slashes"), ("declared_sha256", "required; checked against the server's hash"),
             ("mtime", "source modification time (ISO 8601), recorded as reported"))),
    E("POST", "/v1/agent/jobs/{job_id}/complete", "agent_complete",
      "Endpoint agent: finish a job with its manifest (compared with the files received; a mismatch fails the job)", "agent", h_agent_complete,
      auth=False, agent=True, body=S.AgentCompleteIn, response=S.AgentCompleteOut),
    E("GET", "/v1/retention", "retention", "Retention policy and the retention status of every case (metadata only; admin)", "retention",
      h_retention, response=S.RetentionOverviewOut),
    E("GET", "/v1/cases/{case_id}/legal-hold", "legal_hold_get", "Legal hold state and its append-only history", "retention", h_legal_hold_get,
      response=S.LegalHoldOut),
    E("POST", "/v1/cases/{case_id}/legal-hold", "legal_hold_set", "Place or release a legal hold, with a reason (admin)", "retention",
      h_legal_hold_set, body=S.LegalHoldIn, response=S.LegalHoldOut, rate="sensitive"),
    E("POST", "/v1/cases/{case_id}/disposals", "disposal_request", "Request disposal of a case's evidence bytes under the retention policy (admin)",
      "retention", h_disposal_request, body=S.DisposalRequestIn, status=201, response=S.DisposalOut, rate="sensitive"),
    E("GET", "/v1/disposals", "disposals", "Disposal requests with their state (admin)", "retention", h_disposals, response=S.DisposalOut, is_list=True),
    E("GET", "/v1/disposals/{request_id}", "disposal_get", "A disposal request, its events and, once executed, its certificate", "retention",
      h_disposal_get, response=S.DisposalOut),
    E("POST", "/v1/disposals/{request_id}/decision", "disposal_decision", "Approve or reject a disposal request (never the requester)", "retention",
      h_disposal_decision, body=S.DisposalDecisionIn, response=S.DisposalOut, rate="sensitive"),
    E("POST", "/v1/disposals/{request_id}/execute", "disposal_execute",
      "Execute an approved disposal: record every item with its hash, then remove the bytes (re-run removes what is left)", "retention",
      h_disposal_execute, response=S.DisposalOut, rate="sensitive"),
    E("GET", "/v1/users", "users_list", "List accounts (admin)", "accounts", h_users, response=S.UserOut, is_list=True),
    E("POST", "/v1/users", "users_create", "Create an account (admin)", "accounts", h_user_create, body=S.UserCreateIn,
      status=201, response=S.UserOut, rate="sensitive"),
    E("POST", "/v1/users/{subject_id}/role", "users_role", "Set the single role of an account (admin)", "accounts",
      h_user_role, body=S.RoleIn, status=204, rate="sensitive"),
    E("POST", "/v1/users/{subject_id}/disable", "users_disable", "Disable an account and revoke its sessions (admin)",
      "accounts", h_user_disable, status=204, rate="sensitive"),
    E("POST", "/v1/users/{subject_id}/enable", "users_enable", "Re-enable an account (admin)", "accounts",
      h_user_enable, status=204, rate="sensitive"),
    E("POST", "/v1/users/{subject_id}/revoke-sessions", "users_revoke", "Revoke every session of an account (admin)",
      "accounts", h_user_revoke, status=204, rate="sensitive"),
    E("POST", "/v1/users/{subject_id}/mfa/reset", "users_mfa_reset", "Remove an account's second factor (lost device) and end its sessions "
      "(admin)", "accounts", h_user_mfa_reset, status=204, rate="sensitive"),
    E("GET", "/v1/users/{subject_id}/identities", "users_identities", "Single sign-on identities linked to an account (admin)", "accounts",
      h_identities, response=S.ExternalIdentityOut, is_list=True),
    E("POST", "/v1/users/{subject_id}/identities", "users_identity_link", "Link a provider identity (issuer, sub) to an account (admin)",
      "accounts", h_identity_link, body=S.ExternalIdentityIn, response=S.ExternalIdentityOut, status=201, rate="sensitive"),
    E("POST", "/v1/identities/{identity_id}/unlink", "identity_unlink", "Unlink a single sign-on identity (admin)", "accounts",
      h_identity_unlink, status=204, rate="sensitive"),
    E("POST", "/v1/users/{subject_id}/reset-password", "users_reset", "Set a new password for an account (admin)",
      "accounts", h_user_reset, body=S.ResetPasswordIn, status=204, rate="sensitive"),
    # cases
    E("GET", "/v1/cases", "cases_list", "Cases the caller is a member of, with their current status", "cases", h_cases,
      response=S.CaseStateOut, is_list=True),
    E("POST", "/v1/cases", "cases_create", "Create a case (the creator becomes its first member)", "cases",
      h_case_create, body=S.CaseCreateIn, status=201, response=S.CaseOut),
    E("GET", "/v1/cases/{case_id}", "cases_get", "Get a case: current state and its full append-only change history", "cases", h_case_get,
      response=S.CaseDetailOut),
    E("POST", "/v1/cases/{case_id}/update", "cases_update",
      "Change the status, name or description of a case (appended to its history; nothing is overwritten)", "cases", h_case_update,
      body=S.CaseUpdateIn, response=S.CaseDetailOut, rate="sensitive"),
    E("GET", "/v1/cases/{case_id}/activity", "cases_activity", "Audit-chain entries concerning this case (members)", "cases",
      h_case_activity, response=S.AuditEventOut, is_list=True,
      query=(("limit", "1..500, default 100"), ("before_seq", "keyset cursor: only entries older than this audit seq"),
             ("engine_steps", "show (default) | hide: leave out per-task/per-tool engine entries, filtered in the query so paging stays correct"))),
    E("GET", "/v1/dashboard", "dashboard", "Operational summary over the caller's own cases (recorded data only)", "cases", h_dashboard,
      response=S.DashboardOut),
    E("GET", "/v1/cases/{case_id}/members", "members_list", "List case members", "cases", h_members,
      response=S.MembersOut),
    E("POST", "/v1/cases/{case_id}/members", "members_add", "Grant case access (creator or admin)", "cases",
      h_member_add, body=S.MemberIn, status=204, rate="sensitive"),
    E("DELETE", "/v1/cases/{case_id}/members/{subject_id}", "members_remove", "Revoke case access (creator or admin)",
      "cases", h_member_remove, status=204, rate="sensitive"),
    # evidence
    E("POST", "/v1/cases/{case_id}/evidence", "evidence_upload",
      "Ingest evidence: raw bytes as application/octet-stream (streamed, size-capped, hashed)", "evidence",
      h_evidence_upload, upload=True, status=201, response=S.EvidenceUploadOut, rate="sensitive",
      query=(("filename", "original file name (sanitised server-side)"), ("source_description", "free text"),
             ("declared_sha256", "if present, the upload is rejected unless it matches"),
             ("triage", "full submits executive triage for this upload only")),
      precheck=(P.EVIDENCE_INGEST, "case", "case_id")),
    E("GET", "/v1/cases/{case_id}/evidence", "evidence_list", "List evidence of a case", "evidence", h_evidence_list,
      response=S.EvidenceOut, is_list=True),
    E("GET", "/v1/evidence/{evidence_id}", "evidence_get", "Evidence metadata and hashes", "evidence", h_evidence_get,
      response=S.EvidenceOut),
    E("POST", "/v1/evidence/{evidence_id}/verify", "evidence_verify",
      "Re-hash the stored evidence and record the result (quarantines on mismatch)", "evidence", h_verify,
      response=S.IntegrityOut, rate="sensitive"),
    E("GET", "/v1/evidence/{evidence_id}/custody", "custody_list", "Chain-of-custody history", "evidence", h_custody,
      response=S.CustodyEventOut, is_list=True),
    E("GET", "/v1/evidence/{evidence_id}/custody/verification", "custody_verify",
      "Verify the custody hash chain against the external anchors", "evidence", h_custody_verify,
      response=S.ChainReportOut),
    E("GET", "/v1/audit/events", "audit_events", "Browse the global audit chain, newest first (admin)", "evidence", h_audit_events,
      response=S.AuditEventOut, is_list=True,
      query=(("limit", "1..500, default 100"), ("before_seq", "keyset cursor"), ("action", "exact action"), ("object_type", "exact object type"),
             ("actor", "exact actor, e.g. user:<subject id>"))),
    E("GET", "/v1/audit/verification", "audit_verify", "Verify the global audit chain (admin)", "evidence",
      h_audit_verify, response=S.ChainReportOut),
    # analysis
    E("POST", "/v1/evidence/{evidence_id}/analyses", "analysis_create",
      "Enqueue an analysis job (executed later by an isolated worker; this process never runs tools)", "analysis",
      h_analysis_create, body=S.AnalysisIn, status=202, response=S.JobOut, rate="sensitive",
      precheck=(P.ANALYSIS_RUN, "evidence", "evidence_id")),
    E("GET", "/v1/jobs/{job_id}", "jobs_get", "Job status (durable; survives restarts)", "analysis", h_job_get,
      response=S.JobOut),
    E("POST", "/v1/jobs/{job_id}/cancel", "jobs_cancel",
      "Request cancellation (immediate if queued; a running job is stopped by its worker)", "analysis", h_job_cancel,
      response=S.JobOut, status=202, rate="sensitive", precheck=(P.ANALYSIS_RUN, "job", "job_id")),
    E("GET", "/v1/evidence/{evidence_id}/jobs", "jobs_list", "Analysis jobs of an evidence item", "analysis",
      h_jobs_list, response=S.JobOut, is_list=True),
    E("GET", "/v1/evidence/{evidence_id}/analyses", "runs_list", "Recorded analysis runs for an evidence item",
      "analysis", h_runs, response=S.RunOut, is_list=True),
    E("GET", "/v1/analyses/{run_id}/observations", "observations_list",
      "Artifacts: what the tool reported, verbatim, paged", "analysis", h_observations, response=S.ObservationPage,
      query=(("limit", "1-5000, default 1000"), ("offset", ">= 0"))),
    # findings
    E("POST", "/v1/cases/{case_id}/findings", "findings_create",
      "Create a finding that cites observations (provenance)", "findings", h_finding_create, body=S.FindingIn,
      status=201, response=S.FindingOut),
    E("GET", "/v1/cases/{case_id}/findings", "findings_list", "Findings with review state", "findings", h_findings,
      response=S.FindingOut, is_list=True),
    E("POST", "/v1/findings/{finding_id}/reviews", "findings_review",
      "Review a finding (a different member than its author)", "findings", h_review, body=S.ReviewIn, status=201,
      response=S.ReviewResultOut),
    # reports
    E("POST", "/v1/cases/{case_id}/reports", "reports_create", "Generate a report from recorded data", "reports",
      h_report_create, status=201, response=S.ReportMetaOut, rate="sensitive"),
    E("GET", "/v1/cases/{case_id}/reports", "reports_list", "Reports of a case", "reports", h_reports,
      response=S.ReportMetaOut, is_list=True),
    E("GET", "/v1/reports/{report_id}", "reports_get", "A report with its JSON content", "reports", h_report_get,
      response=S.ReportOut),
    E("GET", "/v1/reports/{report_id}/download", "reports_download", "Download as JSON or PDF (attachment)", "reports",
      h_report_download, rate="sensitive", query=(("format", "json (default) or pdf"),),
      download={"application/json": "JSON report", "application/pdf": "PDF report"}),
    # evidence graph
    E("POST", "/v1/cases/{case_id}/graph/requests", "graph_request",
      "Queue a correlation of the case's recorded artifacts (computed later by a worker; never in this process)", "graph",
      h_graph_request, body=S.GraphRequestIn, status=202, response=S.GraphRequestOut, rate="sensitive",
      precheck=(P.GRAPH_REQUEST, "case", "case_id")),
    E("GET", "/v1/graph/requests/{request_id}", "graph_request_get", "State of a correlation request", "graph",
      h_graph_request_get, response=S.GraphRequestOut),
    E("GET", "/v1/cases/{case_id}/graph/runs", "graph_runs", "Completed and failed correlation runs (inputs digest, rule versions, skipped inputs)",
      "graph", h_graph_runs, response=S.GraphRunOut, is_list=True),
    E("GET", "/v1/cases/{case_id}/graph/status", "graph_status",
      "Is the stored graph current? Latest run, freshness (current/stale/superseded) with reasons and versions, row counts per status",
      "graph", h_graph_status, response=S.GraphStatusOut),
    E("GET", "/v1/cases/{case_id}/artifacts", "artifacts_list", "Normalized artifacts, paged", "graph", h_artifacts, response=S.ArtifactPage,
      query=(("type", "artifact type"), ("evidence_id", "one evidence item"), ("limit", "1-5000, default 1000"), ("offset", ">= 0"),
             ("include_history", "true: also superseded / source_unavailable rows (default false)"))),
    E("GET", "/v1/artifacts/{artifact_id}", "artifacts_get", "One artifact with its verbatim source records", "graph", h_artifact_get,
      response=S.ArtifactOut),
    E("GET", "/v1/artifacts/{artifact_id}/provenance", "artifacts_provenance",
      "Evidence, analysis run, tool/version and source observations behind an artifact", "graph", h_artifact_provenance,
      response=S.ArtifactProvenanceOut),
    E("GET", "/v1/cases/{case_id}/entities", "entities_list", "Entities (groups of artifacts matched by a rule)", "graph", h_entities,
      response=S.EntityOut, is_list=True,
      query=(("type", "entity type"), ("include_history", "true: also superseded / source_unavailable rows (default false)"))),
    E("GET", "/v1/entities/{entity_id}", "entities_get", "An entity with its member artifacts and relationships", "graph", h_entity_get,
      response=S.EntityDetailOut),
    E("GET", "/v1/cases/{case_id}/relationships", "relationships_list",
      "Correlations (not proof of causation); each cites its rule and supporting artifacts", "graph", h_relationships,
      response=S.RelationshipOut, is_list=True,
      query=(("type", "relationship type"), ("include_history", "true: also superseded / source_unavailable rows (default false)"))),
    E("GET", "/v1/relationships/{relationship_id}", "relationships_get", "A relationship with supporting artifacts and sources", "graph",
      h_relationship_get, response=S.RelationshipDetailOut),
    E("GET", "/v1/cases/{case_id}/timeline", "timeline", "Deterministic, bounded timeline: dated entries in explicit order, undated/uncertain ones listed apart (order is not causation)", "graph",
      h_timeline, response=S.TimelineOut,
      query=(("evidence_id", "one evidence item"), ("start", "UTC lower bound, e.g. 2024-01-31T12:00:00Z"), ("end", "UTC upper bound"),
             ("limit", "1-1000, default 200 (dated entries)"), ("offset", "0-100000"), ("undated_limit", "1-1000, default 200"),
             ("undated_offset", "0-100000"),
             ("cursor", "position token from paging.entries.next_cursor (instead of offset)"), ("undated_cursor", "same for the undated section"),
             ("include_history", "true: also superseded / source_unavailable artifacts (default false)"))),
    # agent & tool engine
    E("GET", "/v1/engine/agents", "engine_agents", "Registered agents with their declared capabilities, schemas and status (only agents that really exist)", "engine",
      h_engine_agents, response=S.EngineAgentOut, is_list=True, query=(("capability", "only agents declaring this capability"),)),
    E("GET", "/v1/engine/tools", "engine_tools", "Registered tools: schemas, permission requirements, restrictions and current availability", "engine",
      h_engine_tools, response=S.EngineToolOut, is_list=True, query=(("capability", "only tools fulfilling this capability"),)),
    E("GET", "/v1/engine/tools/{tool_id}/status", "engine_tool_status", "Availability of one tool (available | degraded | unavailable) with the reason", "engine",
      h_engine_tool_status, response=S.EngineToolStatusOut),
    E("POST", "/v1/cases/{case_id}/engine/requests", "engine_submit",
      "Submit an investigation request (a task graph). The API validates and records it; execution happens in the engine runner, never in this process", "engine",
      h_engine_submit, body=S.EngineRequestIn, status=202, response=S.EngineRequestOut, rate="sensitive",
      precheck=(P.ENGINE_SUBMIT, "case", "case_id")),
    E("POST", "/v1/cases/{case_id}/engine/investigations", "engine_investigate",
      "Submit ONE investigation for evidence of the case: the engine builds an evidence-aware task graph (verify, classify, then PDF triage or the disk "
      "partition pipeline as the type warrants) and records it like any request; execution happens in the engine runner", "engine",
      h_engine_investigate, body=S.EngineInvestigationIn, status=202, response=S.EngineInvestigationOut, rate="sensitive",
      precheck=(P.ENGINE_SUBMIT, "case", "case_id")),
    E("GET", "/v1/engine/director/goals", "director_goals", "Goals the rule-based Director can plan (no model is used)", "engine",
      h_director_goals, response=S.DirectorGoalOut, is_list=True),
    E("POST", "/v1/cases/{case_id}/engine/assistant", "case_assistant",
      "Search recent case results and optionally request a goal suggestion with named provider consent", "engine",
      h_case_assistant, body=S.AssistantIn, response=S.AssistantOut, rate="sensitive",
      precheck=(P.ENGINE_READ, "case", "case_id")),
    E("POST", "/v1/cases/{case_id}/engine/director/preview", "director_preview",
      "Validate a Director plan without creating a request", "engine", h_director_preview, body=S.DirectorIn,
      response=S.DirectorPreviewOut, rate="sensitive", precheck=(P.ENGINE_SUBMIT, "case", "case_id")),
    E("POST", "/v1/cases/{case_id}/engine/director", "director_submit",
      "State a goal (an id, or a sentence mapped to one by keyword rules) and submit the budgeted task graph the Director plans for it. Rule-based: no model, "
      "no tool is run here, and a plan that does not fit the budget is refused", "engine",
      h_director, body=S.DirectorIn, status=202, response=S.EngineInvestigationOut, rate="sensitive",
      precheck=(P.ENGINE_SUBMIT, "case", "case_id")),
    E("GET", "/v1/engine/requests/{request_id}/verification", "engine_verify",
      "The Verifier's record for a finished request: every finding checked for evidence, hash, run, tool, rule and rating. A request with problems has no report", "engine",
      h_engine_verify, response=S.VerificationOut),
    E("GET", "/v1/engine/requests/{request_id}/advice", "engine_advise",
      "Proposed next steps from a finished request: hunts, playbooks, endpoint collection profiles and an offline IOC list. Proposals only; nothing is created or run", "engine",
      h_engine_advise, response=S.AdviceOut),
    E("GET", "/v1/engine/requests/{request_id}/progress", "director_progress", "How far a request has got: counts per state, skipped branches, failures", "engine",
      h_director_progress, response=S.DirectorProgressOut),
    E("GET", "/v1/cases/{case_id}/engine/requests", "engine_requests", "Execution history of the case (newest first)", "engine",
      h_engine_requests, response=S.EngineRequestListItemOut, is_list=True, query=(("limit", "1-200, default 50"),)),
    E("GET", "/v1/engine/requests/{request_id}/report", "engine_report", "Investigation report of a finished request (json, html, pdf, or its placed timeline as Timesketch JSONL), built only from recorded results", "engine",
      h_engine_report, rate="sensitive", query=(("format", "json (default), html, pdf or timesketch"),),
      download={"text/html": "HTML report", "application/pdf": "PDF report", "application/x-ndjson": "Timesketch JSONL timeline"}),
    E("GET", "/v1/engine/requests/{request_id}", "engine_request_get", "Status of a request, its tasks and, when finished, the consolidated result", "engine",
      h_engine_request_get, response=S.EngineRequestOut),
    E("POST", "/v1/engine/requests/{request_id}/cancel", "engine_cancel", "Ask for cancellation; the runner stops running tasks and cancels the rest", "engine",
      h_engine_cancel, body=S.EmptyIn, status=202, response=S.EngineRequestOut, rate="sensitive",
      precheck=(P.ENGINE_SUBMIT, "engine_request", "request_id")),
    E("POST", "/v1/engine/requests/{request_id}/findings/{item_id}/review", "engine_finding_review", "Analyst review of one finding of a finished request (appended to the audit chain; the finding is not altered)", "engine",
      h_engine_finding_review, body=S.EngineFindingReviewIn, rate="sensitive", precheck=(P.FINDING_REVIEW, "engine_request", "request_id")),
    E("GET", "/v1/engine/requests/{request_id}/finding-reviews", "engine_finding_reviews", "Review history of the findings of a request, per finding id", "engine",
      h_engine_finding_reviews),
    E("GET", "/v1/engine/tasks/{task_id}", "engine_task_get", "One task: state, result, error and its full hash-chained event history", "engine",
      h_engine_task_get, response=S.EngineTaskOut),
]
