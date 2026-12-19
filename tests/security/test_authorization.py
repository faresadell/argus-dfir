"""Authorization and audit-identity tests: allow AND deny for every sensitive service operation."""
import ast
import inspect
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from support import CORE, ServiceTestCase, dev_auth, force_remove  # noqa: E402

from argus_core.auth import Permission, Principal, UnconfiguredAuthenticator
from argus_core.config import Config
from argus_core.errors import AuthenticationError, AuthorizationError, NotFoundError, ToolUnavailableError, ValidationError
from argus_core.service import EvidenceService

# operation -> (required permission, callable(test, principal))

def _set_event():
    import threading
    e = threading.Event()
    e.set()                      # an already-stopped serve returns at once
    return e


OPS = {
    "create_case": (Permission.CASE_CREATE, lambda t, p: t.svc.create_case(p, "authz case")),
    "ingest": (Permission.EVIDENCE_INGEST, lambda t, p: t.svc.ingest(p, t.case.id, t.src_file)),
    "verify": (Permission.EVIDENCE_VERIFY, lambda t, p: t.svc.verify(p, t.rec.id)),
    "open_for_analysis": (Permission.EVIDENCE_OPEN, lambda t, p: t.svc.open_for_analysis(p, t.rec.id, "authz-test")),
    "custody_log": (Permission.CUSTODY_READ, lambda t, p: t.svc.custody_log(p, t.rec.id)),
    "verify_custody_chain": (Permission.CUSTODY_VERIFY, lambda t, p: t.svc.verify_custody_chain(p, t.rec.id)),
    "verify_audit_chain": (Permission.AUDIT_VERIFY, lambda t, p: t.svc.verify_audit_chain(p)),
    "list_cases": (Permission.CASE_READ, lambda t, p: t.svc.list_cases(p)),
    "get_case": (Permission.CASE_READ, lambda t, p: t.svc.get_case(p, t.case.id)),
    "list_evidence": (Permission.CASE_READ, lambda t, p: t.svc.list_evidence(p, t.case.id)),
    "get_evidence": (Permission.CASE_READ, lambda t, p: t.svc.get_evidence(p, t.rec.id)),
    "grant_case_access": (Permission.CASE_ACCESS_MANAGE, lambda t, p: t.svc.grant_case_access(p, t.case.id, "u-new")),
    "revoke_case_access": (Permission.CASE_ACCESS_MANAGE, lambda t, p: t.svc.revoke_case_access(p, t.case.id, "u-new")),
    "case_members": (Permission.CASE_ACCESS_MANAGE, lambda t, p: t.svc.case_members(p, t.case.id)),
    "run_analysis": (Permission.ANALYSIS_RUN, lambda t, p: t.svc.run_analysis(p, t.rec.id, "exiftool")),
    "submit_analysis": (Permission.ANALYSIS_RUN, lambda t, p: t.svc.submit_analysis(p, t.rec.id, "exiftool")),
    "get_job": (Permission.ANALYSIS_READ, lambda t, p: t.svc.get_job(p, t.job.job.id)),
    "get_job_events": (Permission.ANALYSIS_READ, lambda t, p: t.svc.get_job_events(p, t.job.job.id)),
    "list_jobs": (Permission.ANALYSIS_READ, lambda t, p: t.svc.list_jobs(p, t.rec.id)),
    "cancel_job": (Permission.ANALYSIS_RUN, lambda t, p: t.svc.cancel_job(p, t.job.job.id)),
    "list_runs": (Permission.ANALYSIS_READ, lambda t, p: t.svc.list_runs(p, t.rec.id)),
    "get_observations": (Permission.ANALYSIS_READ, lambda t, p: t.svc.get_observations(p, t.run.id)),
    "create_finding": (Permission.FINDING_CREATE, lambda t, p: t.svc.create_finding(p, t.case.id, "t", "d", "hypothesis")),
    "review_finding": (Permission.FINDING_REVIEW, lambda t, p: t.svc.review_finding(p, t.finding.id, "confirmed")),
    "list_findings": (Permission.FINDING_READ, lambda t, p: t.svc.list_findings(p, t.case.id)),
    "generate_report": (Permission.REPORT_GENERATE, lambda t, p: t.svc.generate_report(p, t.case.id)),
    "get_report": (Permission.REPORT_READ, lambda t, p: t.svc.get_report(p, t.report.id)),
    "list_reports": (Permission.REPORT_READ, lambda t, p: t.svc.list_reports(p, t.case.id)),
    "render_report_pdf": (Permission.REPORT_READ, lambda t, p: t.svc.render_report_pdf(p, t.report.id)),
    "request_graph": (Permission.GRAPH_REQUEST, lambda t, p: t.svc.request_graph(p, t.case.id)),
    "graph_request_status": (Permission.GRAPH_READ, lambda t, p: t.svc.graph_request_status(p, t.greq["request"].id)),
    "list_graph_runs": (Permission.GRAPH_READ, lambda t, p: t.svc.list_graph_runs(p, t.case.id)),
    "list_artifacts": (Permission.GRAPH_READ, lambda t, p: t.svc.list_artifacts(p, t.case.id)),
    "get_artifact": (Permission.GRAPH_READ, lambda t, p: t.svc.get_artifact(p, "no-such-artifact")),
    "artifact_provenance": (Permission.GRAPH_READ, lambda t, p: t.svc.artifact_provenance(p, "no-such-artifact")),
    "graph_freshness": (Permission.GRAPH_READ, lambda t, p: t.svc.graph_freshness(p, t.case.id)),
    "get_memberships": (Permission.GRAPH_READ, lambda t, p: t.svc.get_memberships(p, t.case.id)),
    "list_entities": (Permission.GRAPH_READ, lambda t, p: t.svc.list_entities(p, t.case.id)),
    "get_entity": (Permission.GRAPH_READ, lambda t, p: t.svc.get_entity(p, "no-such-entity")),
    "list_relationships": (Permission.GRAPH_READ, lambda t, p: t.svc.list_relationships(p, t.case.id)),
    "get_relationship": (Permission.GRAPH_READ, lambda t, p: t.svc.get_relationship(p, "no-such-relationship")),
    "graph_timeline": (Permission.GRAPH_READ, lambda t, p: t.svc.graph_timeline(p, t.case.id)),
    "engine_list_agents": (Permission.ENGINE_READ, lambda t, p: t.svc.engine_list_agents(p)),
    "engine_list_tools": (Permission.ENGINE_READ, lambda t, p: t.svc.engine_list_tools(p)),
    "engine_tool_status": (Permission.ENGINE_READ, lambda t, p: t.svc.engine_tool_status(p, "evidence.verify")),
    "submit_engine_request": (Permission.ENGINE_SUBMIT, lambda t, p: t.svc.submit_engine_request(
        p, t.case.id, {"tasks": [{"node": "d", "capability": "evidence.describe", "inputs": {"evidence_id": t.rec.id}}], "evidence_ids": [t.rec.id]})),
    "submit_investigation": (Permission.ENGINE_SUBMIT, lambda t, p: t.svc.submit_investigation(p, t.case.id, [t.rec.id])),
    "get_engine_request": (Permission.ENGINE_READ, lambda t, p: t.svc.get_engine_request(p, t.ereq["id"])),
    "case_assistant": (Permission.ENGINE_READ, lambda t, p: t.svc.case_assistant(p, t.case.id)),
    "list_engine_requests": (Permission.ENGINE_READ, lambda t, p: t.svc.list_engine_requests(p, t.case.id)),
    "review_engine_finding": (Permission.FINDING_REVIEW, lambda t, p: t.svc.review_engine_finding(p, t.ereq["id"], "0" * 24, "confirmed")),
    "engine_finding_reviews": (Permission.ENGINE_READ, lambda t, p: t.svc.engine_finding_reviews(p, t.ereq["id"])),
    "engine_report": (Permission.ENGINE_READ, lambda t, p: t.svc.engine_report(p, t.ereq["id"])),
    "engine_verify": (Permission.ENGINE_READ, lambda t, p: t.svc.engine_verify(p, t.ereq["id"])),
    "engine_advise": (Permission.ENGINE_READ, lambda t, p: t.svc.engine_advise(p, t.ereq["id"])),
    "director_goals": (Permission.ENGINE_READ, lambda t, p: t.svc.director_goals(p)),
    "director_progress": (Permission.ENGINE_READ, lambda t, p: t.svc.director_progress(p, t.ereq["id"])),
    "preview_director": (Permission.ENGINE_SUBMIT, lambda t, p: t.svc.preview_director(p, t.case.id, [t.rec.id])),
    "submit_director": (Permission.ENGINE_SUBMIT, lambda t, p: t.svc.submit_director(p, t.case.id, [t.rec.id], goal="full_triage")),
    "get_engine_task": (Permission.ENGINE_READ, lambda t, p: t.svc.get_engine_task(p, t.ereq["tasks"][0]["id"])),
    "engine_run_pending": (Permission.ENGINE_SUBMIT, lambda t, p: t.svc.engine_run_pending(p, 1)),
    "engine_serve": (Permission.ENGINE_SUBMIT, lambda t, p: t.svc.engine_serve(p, _set_event(), drain_s=0.1)),
    "cancel_engine_request": (Permission.ENGINE_SUBMIT, lambda t, p: t.svc.cancel_engine_request(p, t.ereq["id"])),
    "create_user": (Permission.USER_MANAGE, lambda t, p: t.svc.create_user(p, "someone.new", "long enough pass", "examiner")),
    "list_users": (Permission.USER_MANAGE, lambda t, p: t.svc.list_users(p)),
    "list_playbooks": (Permission.INCIDENT_READ, lambda t, p: t.svc.list_playbooks(p)),
    "list_my_incidents": (Permission.INCIDENT_READ, lambda t, p: t.svc.list_my_incidents(p)),
    "list_case_incidents": (Permission.INCIDENT_READ, lambda t, p: t.svc.list_case_incidents(p, t.case.id)),
    "get_incident": (Permission.INCIDENT_READ, lambda t, p: t.svc.get_incident(p, t.incident["id"])),
    "incident_timeline": (Permission.INCIDENT_READ, lambda t, p: t.svc.incident_timeline(p, t.incident["id"])),
    "incident_report": (Permission.INCIDENT_READ, lambda t, p: t.svc.incident_report(p, t.incident["id"])),
    "create_incident": (Permission.INCIDENT_WRITE, lambda t, p: t.svc.create_incident(p, t.case.id, "i", "malware", "low", "p4")),
    "update_incident": (Permission.INCIDENT_WRITE, lambda t, p: t.svc.update_incident(p, t.incident["id"], severity="high")),
    "apply_playbook": (Permission.INCIDENT_WRITE, lambda t, p: t.svc.apply_playbook(p, t.incident["id"], "malware")),
    "add_incident_task": (Permission.INCIDENT_WRITE, lambda t, p: t.svc.add_incident_task(p, t.incident["id"], "t", "triage", "collect")),
    "add_lesson": (Permission.INCIDENT_WRITE, lambda t, p: t.svc.add_lesson(p, t.incident["id"], "lesson", "l")),
    "update_incident_task": (Permission.INCIDENT_WRITE, lambda t, p: t.svc.update_incident_task(p, t.itask, "note", note="n")),
    "decide_incident_task": (Permission.INCIDENT_APPROVE, lambda t, p: t.svc.decide_incident_task(p, t.itask, "approve")),
    "license_status": (Permission.SELF_SERVICE, lambda t, p: t.svc.license_status(p)),
    "install_license": (Permission.LICENSE_MANAGE, lambda t, p: t.svc.install_license(p, "{}")),
    "ai_settings": (Permission.AI_MANAGE, lambda t, p: t.svc.ai_settings(p)),
    "configure_ai": (Permission.AI_MANAGE, lambda t, p: t.svc.configure_ai(p, "none")),
    "support_bundle": (Permission.SUPPORT_BUNDLE, lambda t, p: t.svc.support_bundle(p)),
    "export_case": (Permission.CASE_EXPORT, lambda t, p: t.svc.export_case(p, t.case.id)),
    "set_user_role": (Permission.USER_MANAGE, lambda t, p: t.svc.set_user_role(p, "u-other", "examiner")),
    "set_user_disabled": (Permission.USER_MANAGE, lambda t, p: t.svc.set_user_disabled(p, "u-other", True)),
    "revoke_user_sessions": (Permission.USER_MANAGE, lambda t, p: t.svc.revoke_user_sessions(p, "u-other")),
    "reset_user_password": (Permission.USER_MANAGE, lambda t, p: t.svc.reset_user_password(p, "u-other", "long enough pass")),
    "change_password": (Permission.SELF_SERVICE, lambda t, p: t.svc.change_password(p, "old", "long enough pass")),
    "logout": (Permission.SELF_SERVICE, lambda t, p: t.svc.logout(p)),
    "whoami": (Permission.SELF_SERVICE, lambda t, p: t.svc.whoami(p)),
    "mfa_status": (Permission.SELF_SERVICE, lambda t, p: t.svc.mfa_status(p)),
    "mfa_enroll": (Permission.SELF_SERVICE, lambda t, p: t.svc.mfa_enroll(p, "pw")),
    "mfa_activate": (Permission.SELF_SERVICE, lambda t, p: t.svc.mfa_activate(p, "123456")),
    "mfa_disable": (Permission.SELF_SERVICE, lambda t, p: t.svc.mfa_disable(p, "pw", "123456")),
    "admin_mfa_reset": (Permission.USER_MANAGE, lambda t, p: t.svc.admin_mfa_reset(p, "u-other")),
    "link_external_identity": (Permission.USER_MANAGE, lambda t, p: t.svc.link_external_identity(p, "u-other", "sub-1", "https://idp.example")),
    "list_external_identities": (Permission.USER_MANAGE, lambda t, p: t.svc.list_external_identities(p, "u-other")),
    "unlink_external_identity": (Permission.USER_MANAGE, lambda t, p: t.svc.unlink_external_identity(p, "x-missing")),
    "list_case_states": (Permission.CASE_READ, lambda t, p: t.svc.list_case_states(p)),
    "get_case_state": (Permission.CASE_READ, lambda t, p: t.svc.get_case_state(p, t.case.id)),
    "update_case": (Permission.CASE_UPDATE, lambda t, p: t.svc.update_case(p, t.case.id, status="in_progress")),
    "case_activity": (Permission.CASE_READ, lambda t, p: t.svc.case_activity(p, t.case.id)),
    "dashboard": (Permission.CASE_READ, lambda t, p: t.svc.dashboard(p)),
    "list_audit_events": (Permission.AUDIT_READ, lambda t, p: t.svc.list_audit_events(p)),
    "retention_overview": (Permission.RETENTION_MANAGE, lambda t, p: t.svc.retention_overview(p)),
    "legal_hold": (Permission.LEGAL_HOLD_READ, lambda t, p: t.svc.legal_hold(p, t.case.id)),
    "set_legal_hold": (Permission.LEGAL_HOLD_MANAGE, lambda t, p: t.svc.set_legal_hold(p, t.case.id, "place", "litigation expected")),
    "request_disposal": (Permission.RETENTION_MANAGE, lambda t, p: t.svc.request_disposal(p, t.case.id, "retention elapsed")),
    "list_disposals": (Permission.RETENTION_MANAGE, lambda t, p: t.svc.list_disposals(p)),
    "get_disposal": (Permission.RETENTION_MANAGE, lambda t, p: t.svc.get_disposal(p, "no-such-request")),
    "decide_disposal": (Permission.RETENTION_MANAGE, lambda t, p: t.svc.decide_disposal(p, "no-such-request", "approve")),
    "execute_disposal": (Permission.RETENTION_MANAGE, lambda t, p: t.svc.execute_disposal(p, "no-such-request")),
    "hunt_library": (Permission.HUNT_READ, lambda t, p: t.svc.hunt_library(p)),
    "import_ioc_set": (Permission.HUNT_WRITE, lambda t, p: t.svc.import_ioc_set(p, t.case.id, "set", "csv", "sha256," + "b" * 64)),
    "list_ioc_sets": (Permission.HUNT_READ, lambda t, p: t.svc.list_ioc_sets(p, t.case.id)),
    "get_ioc_set": (Permission.HUNT_READ, lambda t, p: t.svc.get_ioc_set(p, t.iocset["id"])),
    "create_hunt": (Permission.HUNT_WRITE, lambda t, p: t.svc.create_hunt(p, t.case.id, "", "library", library_id="sudo_use")),
    "list_case_hunts": (Permission.HUNT_READ, lambda t, p: t.svc.list_case_hunts(p, t.case.id)),
    "list_my_hunts": (Permission.HUNT_READ, lambda t, p: t.svc.list_my_hunts(p)),
    "get_hunt": (Permission.HUNT_READ, lambda t, p: t.svc.get_hunt(p, t.hunt["id"])),
    "run_hunt": (Permission.HUNT_RUN, lambda t, p: t.svc.run_hunt(p, t.hunt["id"])),
    "list_hunt_runs": (Permission.HUNT_READ, lambda t, p: t.svc.list_hunt_runs(p, t.hunt["id"])),
    "get_hunt_run": (Permission.HUNT_READ, lambda t, p: t.svc.get_hunt_run(p, t.hrun["id"])),
    "add_hunt_note": (Permission.HUNT_WRITE, lambda t, p: t.svc.add_hunt_note(p, t.hunt["id"], "note")),
    "conclude_hunt": (Permission.HUNT_WRITE, lambda t, p: t.svc.conclude_hunt(p, t.hunt2["id"], "refuted", "no activity in covered data")),
    "reopen_hunt": (Permission.HUNT_WRITE, lambda t, p: t.svc.reopen_hunt(p, t.hunt2["id"], "new evidence")),
    "escalate_hunt": (Permission.HUNT_WRITE, lambda t, p: t.svc.escalate_hunt(p, t.hunt["id"], "high", "p2")),
    "attack_coverage": (Permission.HUNT_READ, lambda t, p: t.svc.attack_coverage(p, t.case.id)),
    "collection_profiles": (Permission.ENDPOINT_READ, lambda t, p: t.svc.collection_profiles(p)),
    "create_enrollment_token": (Permission.ENDPOINT_MANAGE, lambda t, p: t.svc.create_enrollment_token(p, "authz", 1)),
    "list_enrollment_tokens": (Permission.ENDPOINT_MANAGE, lambda t, p: t.svc.list_enrollment_tokens(p)),
    "revoke_enrollment_token": (Permission.ENDPOINT_MANAGE, lambda t, p: t.svc.revoke_enrollment_token(p, t.tok2["id"])),
    "list_endpoints": (Permission.ENDPOINT_READ, lambda t, p: t.svc.list_endpoints(p)),
    "get_endpoint": (Permission.ENDPOINT_READ, lambda t, p: t.svc.get_endpoint(p, t.endpoint["endpoint_id"])),
    "revoke_endpoint": (Permission.ENDPOINT_MANAGE, lambda t, p: t.svc.revoke_endpoint(p, t.endpoint2["endpoint_id"], "retired")),
    "request_collection": (Permission.ENDPOINT_COLLECT, lambda t, p: t.svc.request_collection(p, t.case.id, t.endpoint["endpoint_id"],
                                                                                              "linux_auth_logs", "authz")),
    "list_case_collections": (Permission.COLLECTION_READ, lambda t, p: t.svc.list_case_collections(p, t.case.id)),
    "list_my_collections": (Permission.COLLECTION_READ, lambda t, p: t.svc.list_my_collections(p)),
    "get_collection": (Permission.COLLECTION_READ, lambda t, p: t.svc.get_collection(p, t.coll["id"])),
    "decide_collection": (Permission.ENDPOINT_COLLECT, lambda t, p: t.svc.decide_collection(p, t.coll2["id"], "approve")),
    "cancel_collection": (Permission.ENDPOINT_COLLECT, lambda t, p: t.svc.cancel_collection(p, t.coll["id"], "not needed")),
}
# run_analysis needs a real tool and a supported file; for it the "allowed" check is only that AUTHORIZATION passes
# (the synthetic .bin evidence is rejected as an unsupported type, which proves the call got past the gate).
# Account methods need the password/session authenticator; the dev authenticator has no accounts, so for those the
# allowed check is that AUTHORIZATION passes (ValidationError "no account management"). Their real behaviour is
# tested in tests/security/test_authentication.py.
UNKNOWN_ID_OPS = {"get_artifact", "artifact_provenance", "get_entity", "get_relationship"}
SOFT_ALLOWED = {"run_analysis", "cancel_job", "create_user", "list_users", "set_user_role", "set_user_disabled",
                "revoke_user_sessions", "reset_user_password", "change_password", "logout",
                "get_artifact", "artifact_provenance", "get_entity", "get_relationship", "engine_report", "engine_verify", "engine_advise", "review_engine_finding",
                "install_license", "update_incident", "apply_playbook", "decide_incident_task",
                "request_disposal", "get_disposal", "decide_disposal", "execute_disposal", "conclude_hunt", "reopen_hunt", "escalate_hunt",
                "decide_collection", "mfa_status", "mfa_enroll", "mfa_activate", "mfa_disable", "admin_mfa_reset", "link_external_identity",
                "list_external_identities", "unlink_external_identity"}
# the expected policy is written out independently of ROLE_PERMISSIONS so a policy change must be deliberate
EXPECTED = {
    "examiner": {"create_case", "ingest", "verify", "open_for_analysis", "custody_log", "verify_custody_chain",
                 "list_cases", "get_case", "list_evidence", "get_evidence", "grant_case_access", "revoke_case_access", "case_members",
                 "run_analysis", "submit_analysis", "get_job", "get_job_events", "list_jobs", "cancel_job", "list_runs", "get_observations", "create_finding", "review_finding", "list_findings",
                 "generate_report", "get_report", "list_reports", "render_report_pdf", "change_password", "logout",
                 "whoami", "request_graph", "graph_request_status", "list_graph_runs", "list_artifacts", "get_artifact",
                 "artifact_provenance", "graph_freshness", "get_memberships", "list_entities", "get_entity", "list_relationships", "get_relationship", "graph_timeline",
                 "engine_list_agents", "engine_list_tools", "engine_tool_status", "submit_engine_request", "submit_investigation", "get_engine_request",
                 "director_goals", "director_progress", "preview_director", "submit_director", "engine_verify", "engine_advise",
                 "case_assistant", "list_engine_requests", "engine_report", "review_engine_finding", "engine_finding_reviews", "get_engine_task", "cancel_engine_request", "engine_run_pending", "engine_serve",
                 "list_case_states", "get_case_state", "update_case", "case_activity", "dashboard", "license_status",
                 "list_playbooks", "list_my_incidents", "list_case_incidents", "get_incident", "incident_timeline", "incident_report",
                 "create_incident", "update_incident", "apply_playbook", "add_incident_task", "add_lesson", "update_incident_task",
                 "decide_incident_task", "legal_hold",
                 "hunt_library", "import_ioc_set", "list_ioc_sets", "get_ioc_set", "create_hunt", "list_case_hunts", "list_my_hunts", "get_hunt",
                 "run_hunt", "list_hunt_runs", "get_hunt_run", "add_hunt_note", "conclude_hunt", "reopen_hunt", "escalate_hunt", "attack_coverage",
                 "collection_profiles", "list_endpoints", "get_endpoint", "request_collection", "list_case_collections", "list_my_collections",
                 "get_collection", "decide_collection", "cancel_collection", "mfa_status", "mfa_enroll", "mfa_activate", "mfa_disable",
                 "export_case"},
    "admin": {"create_user", "list_users", "set_user_role", "set_user_disabled", "revoke_user_sessions",
              "reset_user_password", "change_password", "logout", "whoami", "verify", "custody_log", "verify_custody_chain", "verify_audit_chain", "grant_case_access",
              "revoke_case_access", "case_members", "list_audit_events", "license_status", "install_license",
              "retention_overview", "legal_hold", "set_legal_hold", "request_disposal", "list_disposals", "get_disposal", "decide_disposal",
              "execute_disposal", "collection_profiles", "create_enrollment_token", "list_enrollment_tokens", "revoke_enrollment_token",
              "list_endpoints", "get_endpoint", "revoke_endpoint", "mfa_status", "mfa_enroll", "mfa_activate", "mfa_disable", "admin_mfa_reset",
              "link_external_identity", "list_external_identities", "unlink_external_identity", "support_bundle", "ai_settings", "configure_ai"},
    "norole": set(),
}


class AuthzBase(ServiceTestCase):
    def setUp(self):
        super().setUp()
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from argus_core.export import ExportSigner
        self.svc.export_signer = ExportSigner(Ed25519PrivateKey.generate())   # ephemeral: export_case really runs for allowed roles
        self.rec, self.src_file, _ = self.ingest()
        # Fixtures for authorization tests only: a run + observation written straight to the repository (no tool is
        # executed and nothing here is presented as an analysis result), a finding by examiner2 and a real report.
        from argus_core.models import AnalysisRun, Observation
        t = "2026-01-01T00:10:00.000001+00:00"
        self.run = AnalysisRun("run-authz", self.case.id, self.rec.id, "exiftool", "0", "/x", "1", "completed",
                               self.examiner.actor_id, t, t, self.rec.sha256, self.rec.sha256, [], 0, {}, {}, "", "",
                               None, 1, False)
        self.svc.repo.record_analysis(self.run, [Observation("obs-authz", "run-authz", self.case.id, self.rec.id,
                                                             "metadata", "k", '"v"', t)])
        self.job = self.svc.submit_analysis(self.examiner, self.rec.id, "exiftool")
        self.finding = self.svc.create_finding(self.examiner2, self.case.id, "authz finding", "d", "observation",
                                               ["obs-authz"])
        self.report = self.svc.generate_report(self.examiner, self.case.id)
        self.greq = self.svc.request_graph(self.examiner, self.case.id)
        self.ereq = self.svc.submit_engine_request(self.examiner, self.case.id, {
            "tasks": [{"node": "d", "capability": "evidence.describe", "inputs": {"evidence_id": self.rec.id}}], "evidence_ids": [self.rec.id]})
        self.incident = self.svc.create_incident(self.examiner, self.case.id, "authz incident", "ransomware", "high", "p2")
        self.itask = self.svc.apply_playbook(self.examiner, self.incident["id"], "ransomware")["tasks"][0]["id"]
        self.iocset = self.svc.import_ioc_set(self.examiner, self.case.id, "authz set", "csv", "sha256," + "a" * 64)
        self.hunt = self.svc.create_hunt(self.examiner, self.case.id, "", "library", library_id="log_cleared")
        self.hunt2 = self.svc.create_hunt(self.examiner, self.case.id, "IOC sweep", "ioc", ioc_set_id=self.iocset["id"])
        self.hrun = self.svc.run_hunt(self.examiner, self.hunt["id"])
        self.svc.run_hunt(self.examiner, self.hunt2["id"])
        tok = self.svc.create_enrollment_token(self.admin, "authz endpoint", 1)
        self.tok2 = self.svc.create_enrollment_token(self.admin, "authz unused", 1)
        self.endpoint = self.svc.enroll_endpoint(tok["token"], "host-a", "linux", "x86_64", "1.0.0")
        self.endpoint2 = self.svc.enroll_endpoint(self.svc.create_enrollment_token(self.admin, "authz second", 1)["token"], "host-b", "linux",
                                                  "x86_64", "1.0.0")
        self.coll = self.svc.request_collection(self.examiner, self.case.id, self.endpoint["endpoint_id"], "linux_auth_logs", "authz")
        self.coll2 = self.svc.request_collection(self.examiner, self.case.id, self.endpoint["endpoint_id"], "linux_shell_history", "authz")
        self.norole = self.auth.authenticate({"username": "norole"})
        self.who = {"examiner": self.examiner, "admin": self.admin, "norole": self.norole}

    def audit(self):
        return [e.payload for e in self.svc.repo.audit_chain()]


class AllowAndDenyMatrix(AuthzBase):
    def test_every_operation_for_every_role(self):
        self.assertEqual(set(OPS), set(m for m, f in inspect.getmembers(EvidenceService, inspect.isfunction)
                                       if hasattr(f, "__required_permission__")))
        for role, allowed in EXPECTED.items():
            for op, (perm, call) in OPS.items():
                with self.subTest(role=role, op=op):
                    if op in allowed:
                        if op in SOFT_ALLOWED:
                            try:
                                call(self, self.who[role])
                            except (ValidationError, ToolUnavailableError, NotFoundError):
                                pass
                            except AuthorizationError as exc:
                                # by-id graph reads of an id that does not exist: the examiner passes the ROLE gate and then gets the
                                # deliberately uniform "access denied" (no oracle for unknown vs foreign ids); a role failure would say
                                # "permission denied: ..." instead.
                                if op not in UNKNOWN_ID_OPS or str(exc) != "access denied":
                                    raise
                        else:
                            call(self, self.who[role])
                    else:
                        before = len(self.audit())
                        with self.assertRaises(AuthorizationError):
                            call(self, self.who[role])
                        last = self.audit()[before:]
                        self.assertEqual([e["action"] for e in last], ["authz_denied"])
                        self.assertEqual(last[0]["actor"], self.who[role].actor_id)
                        self.assertEqual(last[0]["details"]["permission"], perm.value)

    def test_registry_matches_policy_expectations(self):
        # EXPECTED (written by hand) and the real policy must agree for every role/operation pair.
        for role, allowed in EXPECTED.items():
            p = self.who[role]
            self.assertEqual({op for op, (perm, _) in OPS.items() if p.can(perm)}, allowed, role)

    def test_denied_operations_have_no_side_effects(self):
        custody_before = len(self.svc.custody_log(self.examiner, self.rec.id))
        evidence_dirs = sorted(p.name for p in self.svc.store.objects.iterdir())
        for role in ("admin", "norole"):
            with self.assertRaises(AuthorizationError):
                self.svc.ingest(self.who[role], self.case.id, self.src_file)
            with self.assertRaises(AuthorizationError):
                self.svc.open_for_analysis(self.who[role], self.rec.id, "x") if role == "norole" \
                    else self.svc.create_case(self.who[role], "nope")
        with self.assertRaises(AuthorizationError):
            self.svc.verify(self.norole, self.rec.id)
        self.assertEqual(len(self.svc.custody_log(self.examiner, self.rec.id)), custody_before)
        self.assertEqual(sorted(p.name for p in self.svc.store.objects.iterdir()), evidence_dirs)
        self.assertEqual(list(self.svc.store.incoming.iterdir()), [])
        self.assertNotIn("analysis_access_granted", [e["action"] for e in self.audit()])

    def test_admin_cannot_obtain_evidence_path(self):
        with self.assertRaises(AuthorizationError):
            self.svc.open_for_analysis(self.admin, self.rec.id, "admin tries")

    def test_audit_chain_and_anchors_remain_valid_after_denials(self):
        with self.assertRaises(AuthorizationError):
            self.svc.create_case(self.admin, "nope")
        self.assertTrue(self.svc.verify_audit_chain(self.admin).ok)


class AuditIdentity(AuthzBase):
    def test_actor_is_derived_from_principal_for_every_audit_and_custody_entry(self):
        self.svc.verify(self.examiner2, self.rec.id)
        self.svc.open_for_analysis(self.examiner, self.rec.id, "test")
        with self.assertRaises(AuthorizationError):
            self.svc.create_case(self.admin, "denied")
        valid = {p.actor_id for p in (self.examiner, self.examiner2, self.admin)}
        # endpoint actors are derived server-side from the authenticated endpoint credential (enrollment writes them)
        valid |= {f"endpoint:{e['endpoint_id']}" for e in (self.endpoint, self.endpoint2)}
        for e in self.audit():
            self.assertIn(e["actor"], valid)
        for ev in self.svc.custody_log(self.examiner, self.rec.id):
            self.assertIn(ev.actor, valid)
        self.assertEqual(self.svc.custody_log(self.examiner, self.rec.id)[0].actor, self.examiner.actor_id)
        self.assertIn(self.examiner2.actor_id, [e.actor for e in self.svc.custody_log(self.examiner, self.rec.id)])

    def test_methods_have_no_caller_supplied_actor_parameter(self):
        for name in OPS:
            params = inspect.signature(getattr(EvidenceService, name)).parameters
            self.assertNotIn("actor", params, name)
            self.assertEqual(list(params)[:2], ["self", "principal"], name)
        with self.assertRaises(TypeError):
            self.svc.verify(self.examiner, self.rec.id, actor="root")

    def test_denial_target_is_sanitized_in_audit(self):
        with self.assertRaises(AuthorizationError):
            self.svc.ingest(self.admin, "evil\n" + "x" * 1000, self.src_file)
        d = self.audit()[-1]
        self.assertEqual(d["action"], "authz_denied")
        self.assertLessEqual(len(d["object_id"]), 128)
        self.assertNotIn("\n", d["object_id"])


class AuthenticationFailures(AuthzBase):
    def test_non_principals_are_rejected(self):
        class Fake:  # duck-typed lookalike that claims every permission
            roles = frozenset()
            actor_id = "user:root"

            def can(self, _):
                return True
        before = len(self.audit())
        for forged in ("examiner1", None, {"username": "examiner1", "roles": ["examiner"]}, Fake(), 42):
            with self.assertRaises(AuthenticationError):
                self.svc.create_case(forged, "forged")
            with self.assertRaises(AuthenticationError):
                self.svc.verify_audit_chain(forged)
        self.assertEqual(len(self.audit()), before)  # unauthenticated attempts have no identity to record

    def test_principal_cannot_be_forged_through_the_constructor(self):
        with self.assertRaises(AuthenticationError):
            Principal("u-ex1", "examiner1", ["admin"], self.auth)

    def test_principal_from_other_authenticator_rejected(self):
        foreign = dev_auth().authenticate({"username": "examiner1"})
        with self.assertRaises(AuthenticationError):
            self.svc.create_case(foreign, "foreign")

    def test_revoked_principal_loses_access_immediately(self):
        self.svc.verify(self.examiner, self.rec.id)
        self.auth.disable("examiner1")
        with self.assertRaises(AuthenticationError):
            self.svc.verify(self.examiner, self.rec.id)
        with self.assertRaises(AuthenticationError):
            self.svc.open_for_analysis(self.examiner, self.rec.id, "after revoke")

    def test_service_requires_an_authenticator(self):
        tmp = Path(tempfile.mkdtemp(prefix="argus-noauth-"))
        try:
            with self.assertRaises(AuthenticationError):
                EvidenceService.open(tmp / "d", None)
        finally:
            force_remove(tmp)

    def test_unconfigured_authenticator_blocks_everything(self):
        tmp = Path(tempfile.mkdtemp(prefix="argus-unconf-"))
        try:
            svc = EvidenceService.open(tmp / "d", UnconfiguredAuthenticator())
            with self.assertRaises(AuthenticationError):
                svc.create_case(self.examiner, "x")  # a principal minted elsewhere is not current here
            with self.assertRaises(AuthenticationError):
                svc.verify_audit_chain(self.admin)
        finally:
            force_remove(tmp)


class NoNetworkSurface(unittest.TestCase):
    """Network access stays closed: the package contains no listener, server or HTTP stack (static check)."""
    FORBIDDEN = {"socket", "socketserver", "http.server", "xmlrpc.server", "asyncio", "ssl", "flask", "fastapi",
                 "uvicorn", "aiohttp", "starlette", "tornado", "gunicorn", "wsgiref", "urllib.request", "http.client"}

    def test_no_network_modules_imported(self):
        offenders = []
        for f in (CORE / "argus_core").glob("*.py"):
            for n in ast.walk(ast.parse(f.read_text())):
                mods = [a.name for a in n.names] if isinstance(n, ast.Import) else \
                    [n.module or ""] if isinstance(n, ast.ImportFrom) else []
                for m in mods:
                    if m in self.FORBIDDEN or m.split(".")[0] in self.FORBIDDEN - {"http.server", "xmlrpc.server",
                                                                                   "urllib.request", "http.client"}:
                        offenders.append((f.name, m))
        self.assertEqual(offenders, [])

    def test_config_has_no_bind_address(self):
        self.assertFalse([f for f in Config.__dataclass_fields__ if f in ("host", "port", "bind", "listen")])


if __name__ == "__main__":
    unittest.main()


# The analysis runner's service account: written out by hand like EXPECTED. It passes the ROLE gate only for these operations, and every
# case-scoped one is still refused because a service account is never a case member (granting it access is refused).
EXPECTED_SERVICE = {"cancel_engine_request", "change_password", "engine_finding_reviews", "engine_list_agents", "engine_list_tools",
                    "engine_report", "engine_run_pending", "engine_serve", "engine_tool_status", "get_engine_request", "get_engine_task",
                    "license_status", "case_assistant", "list_engine_requests", "logout", "mfa_activate", "mfa_disable", "mfa_enroll", "mfa_status",
                    "submit_engine_request", "submit_investigation", "preview_director", "submit_director", "director_goals", "director_progress", "engine_verify", "engine_advise", "whoami"}


class ServiceRole(AuthzBase):
    def setUp(self):
        super().setUp()
        # A dev identity with the service role, added here rather than in tests/support.py (whose digest pins recorded capability evidence).
        from argus_core.devauth import DevIdentityAuthenticator
        from support import DEV_USERS
        self.svc.authenticator = DevIdentityAuthenticator(
            [dict(u) for u in DEV_USERS] + [{"username": "runner-svc", "subject_id": "u-svc", "roles": ["service"]}])
        self.svcacct = self.svc.authenticator.authenticate({"username": "runner-svc"})

    def test_policy_matches_expectation(self):
        self.assertEqual({op for op, (perm, _) in OPS.items() if self.svcacct.can(perm)}, EXPECTED_SERVICE)

    def test_everything_else_is_denied_and_audited(self):
        for op, (perm, call) in OPS.items():
            if op in EXPECTED_SERVICE:
                continue
            with self.subTest(op=op):
                before = len(self.audit())
                with self.assertRaises(AuthorizationError):
                    call(self, self.svcacct)
                self.assertEqual([e["action"] for e in self.audit()[before:]], ["authz_denied"])

    def test_no_case_work_even_with_engine_submit(self):
        for op in ("submit_engine_request", "submit_investigation", "cancel_engine_request", "get_engine_request", "get_engine_task",
                   "case_assistant", "list_engine_requests", "engine_report", "engine_finding_reviews"):
            with self.subTest(op=op), self.assertRaises(AuthorizationError):
                OPS[op][1](self, self.svcacct)
