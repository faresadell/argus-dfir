"""The endpoint table. Each handler maps one HTTP operation onto ONE `EvidenceService` call and serialises the result
through an allowlist model. No authorization decision is made here: the service decides (roles, case membership,
integrity gates, audit). The table also drives routing, rate-limit classes and the OpenAPI document."""
from __future__ import annotations

import threading
from dataclasses import dataclass
from typing import Any, Callable, Optional

from starlette.responses import Response

from argus_core.auth import Permission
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


def _list(model, items):
    return [model.model_validate(i).model_dump(mode="json") for i in items]


def _one(model, item):
    return model.model_validate(item).model_dump(mode="json")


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


# ---- authentication -----------------------------------------------------------------------------------------------
def h_login(c: Ctx):
    s = c.api.settings
    retry = c.api.limiter.check("login-user", c.body.username.strip().lower(), s.rate_login_user_per_min)
    if retry:
        raise ApiError(429, "rate_limited", "too many attempts, slow down", {"Retry-After": str(retry)})
    if not c.api.login_slots.acquire(timeout=2):
        raise ApiError(503, "busy", "the server is busy, retry shortly", {"Retry-After": "2"})
    try:
        res = c.svc.authenticator.login(c.body.username, c.body.password)
    except (AuthenticationError, ValidationError):
        raise ApiError(401, "invalid_credentials", "invalid credentials")
    finally:
        c.api.login_slots.release()
    return S.LoginOut(token=res.token, expires_at=res.expires_at,
                      user=S.UserOut(subject_id=res.principal.subject_id, username=res.principal.username,
                                     roles=sorted(r.value for r in res.principal.roles))).model_dump(mode="json")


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
def h_cases(c: Ctx):
    return _list(S.CaseOut, c.svc.list_cases(c.principal))


def h_case_create(c: Ctx):
    return _one(S.CaseOut, c.svc.create_case(c.principal, c.body.name, c.body.description))


def h_case_get(c: Ctx):
    return _one(S.CaseOut, c.svc.get_case(c.principal, c.params["case_id"]))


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
    return _one(S.EvidenceOut, rec)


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
    return _job(c.svc.submit_analysis(c.principal, c.params["evidence_id"], c.body.tool))


_TERMINAL = ("succeeded", "failed", "cancelled")


def _job(v):
    err = None
    if v.status == "failed":
        err = {"reason": str(v.detail.get("reason", "failed"))[:80]}
    return S.JobOut(id=v.job.id, evidence_id=v.job.evidence_id, tool=v.job.tool, profile=v.job.profile,
                    status=v.status, attempt=v.attempt, max_attempts=v.job.max_attempts, created_at=v.job.created_at,
                    updated_at=v.updated_at, finished_at=v.updated_at if v.status in _TERMINAL else None,
                    run_id=v.run_id, error=err).model_dump(mode="json")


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


E = Endpoint
P = Permission
ENDPOINTS: list[Endpoint] = [
    E("GET", "/healthz", "healthz", "Liveness (no data, no auth)", "meta", h_healthz, auth=False, response=S.HealthOut),
    E("GET", "/readyz", "readyz", "Readiness: database reachable and schema present", "meta", h_readyz, auth=False,
      response=S.HealthOut),
    E("GET", "/v1/openapi.json", "openapi", "This OpenAPI document", "meta", h_openapi, auth=False),
    E("GET", "/v1/tools", "tools", "Tool catalog and REAL integration status", "tools", h_tools, response=S.ToolOut,
      is_list=True, description="`integrated` is true only when an adapter with execution, parsing and tests exists."),
    # authentication
    E("POST", "/v1/auth/login", "login", "Log in; returns a bearer token (shown once)", "auth", h_login, auth=False,
      body=S.LoginIn, response=S.LoginOut, rate="login"),
    E("POST", "/v1/auth/logout", "logout", "Revoke the current session", "auth", h_logout, status=204),
    E("GET", "/v1/auth/session", "session", "Who am I (resolved server-side from the token)", "auth", h_session,
      response=S.UserOut),
    E("POST", "/v1/auth/password", "change_password", "Change own password; revokes all own sessions", "auth",
      h_password, body=S.PasswordChangeIn, status=204, rate="sensitive"),
    # accounts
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
    E("POST", "/v1/users/{subject_id}/reset-password", "users_reset", "Set a new password for an account (admin)",
      "accounts", h_user_reset, body=S.ResetPasswordIn, status=204, rate="sensitive"),
    # cases
    E("GET", "/v1/cases", "cases_list", "Cases the caller is a member of", "cases", h_cases, response=S.CaseOut,
      is_list=True),
    E("POST", "/v1/cases", "cases_create", "Create a case (the creator becomes its first member)", "cases",
      h_case_create, body=S.CaseCreateIn, status=201, response=S.CaseOut),
    E("GET", "/v1/cases/{case_id}", "cases_get", "Get a case", "cases", h_case_get, response=S.CaseOut),
    E("GET", "/v1/cases/{case_id}/members", "members_list", "List case members", "cases", h_members,
      response=S.MembersOut),
    E("POST", "/v1/cases/{case_id}/members", "members_add", "Grant case access (creator or admin)", "cases",
      h_member_add, body=S.MemberIn, status=204, rate="sensitive"),
    E("DELETE", "/v1/cases/{case_id}/members/{subject_id}", "members_remove", "Revoke case access (creator or admin)",
      "cases", h_member_remove, status=204, rate="sensitive"),
    # evidence
    E("POST", "/v1/cases/{case_id}/evidence", "evidence_upload",
      "Ingest evidence: raw bytes as application/octet-stream (streamed, size-capped, hashed)", "evidence",
      h_evidence_upload, upload=True, status=201, response=S.EvidenceOut, rate="sensitive",
      query=(("filename", "original file name (sanitised server-side)"), ("source_description", "free text"),
             ("declared_sha256", "if present, the upload is rejected unless it matches")),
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
]
