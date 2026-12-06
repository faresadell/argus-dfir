"""Cloud, SaaS and identity audit logs through API -> runner -> engine on SYNTHETIC fixtures (tests/fixtures/cloudfix.py). FIXTURE-based: real engine,
runner, authorization, audit and signed report; synthetic bytes in each provider's documented export shape."""
import sys
import unittest
from pathlib import Path

sys.path[:0] = [str(Path(__file__).resolve().parent), str(Path(__file__).resolve().parents[1]), str(Path(__file__).resolve().parents[1] / "fixtures")]
import cloudfix as F  # noqa: E402
import test_engine_documents as _td  # noqa: E402


def rules(rep):
    return sorted(f["rule"] for f in rep["findings"] if f["rule"])


class Cloud(_td.Documents):
    def test_cloudtrail_ground_truth(self):
        ts, rep = self._go(F.cloudtrail())
        self.assertEqual(ts["e0.classify"]["result"]["result"]["output"]["family"], "cloud_log")
        self.assertEqual(ts["e0.cloud"]["state"], "completed")
        self.assertEqual(rules(rep), ["cloud_access_denied_burst", "cloud_aws_root_activity", "cloud_logging_disabled", "cloud_password_spray",
                                      "cloud_privilege_change", "cloud_signin_no_mfa", "cloud_success_after_failures"])
        f = {x["rule"]: x for x in rep["findings"] if x["rule"]}
        self.assertEqual(f["cloud_privilege_change"]["severity"], "high")              # AdministratorAccess attached
        self.assertIn(F.SPRAY_IP, f["cloud_password_spray"]["title"])
        self.assertIn("u3", f["cloud_signin_no_mfa"]["title"])                         # the only successful single-factor sign-in
        kinds = sorted({e["kind"] for e in rep["timeline"]})
        self.assertEqual(kinds, ["cloud.logging_change", "cloud.privilege_change", "cloud.signin"])      # root events are a sign-in and a privilege change here

    def test_identity_and_saas_sources_in_one_request(self):
        ts, rep = self._go(F.entra_signin(), F.okta(), F.m365_json())
        self.assertEqual([ts[f"e{i}.cloud"]["state"] for i in range(3)], ["completed"] * 3)
        self.assertEqual(rules(rep), ["cloud_mail_forwarding", "cloud_mfa_fatigue", "cloud_mfa_fatigue", "cloud_privilege_change", "cloud_signin_no_mfa"])
        fwd = next(x for x in rep["findings"] if x["rule"] == "cloud_mail_forwarding")
        self.assertIn("drop@exfil.test", fwd["detail"])
        self.assertTrue(any(e["kind"] == "cloud.mail_forwarding" for e in rep["timeline"]))

    def test_gcp_workspace_and_azure(self):
        ts, rep = self._go(F.gcp(), F.workspace(), F.azure_activity())
        self.assertEqual(rules(rep), ["cloud_logging_disabled", "cloud_privilege_change", "cloud_privilege_change", "cloud_privilege_change",
                                      "cloud_signin_no_mfa"])

    def test_manager_review_explanations_and_cross_domain_pivot(self):
        line = "Mar  5 12:00:0{n} h sshd[1]: Failed password for root from " + F.SPRAY_IP + " port 22 ssh2\n"
        auth = "".join(line.format(n=i) for i in range(1, 7)).encode()
        ts, rep = self._go(F.cloudtrail(), auth)
        self.assertEqual(rep["report_version"], 2)
        mr = rep["manager_review"]
        self.assertEqual([c["status"] for c in mr["coverage"]], ["analysed", "analysed"])
        self.assertEqual(mr["gaps"], [])
        piv = {(p["kind"], p["value"]): p for p in mr["pivots"]}
        self.assertIn(("ip", F.SPRAY_IP), piv)                                  # same literal address in the auth log and in CloudTrail
        self.assertEqual(len(piv[("ip", F.SPRAY_IP)]["evidence_ids"]), 2)
        self.assertTrue(any("identity provider" in r["text"] for r in mr["recommendations"]))
        for f in rep["findings"]:
            ex = f["explanation"]
            self.assertTrue(ex["evidence"] and all(len(b["sha256"]) == 64 for b in ex["evidence"]))
            if f["rule"]:
                self.assertTrue(ex["catalogued"], f["rule"])
                self.assertTrue(ex["tools"], f["rule"])                          # the tools and versions that produced it
        from argus_core.engine.report import render_html, render_pdf, verify_report
        self.assertTrue(verify_report(rep))
        page = render_html(rep)
        for txt in ("Investigation review", "Recommended next steps (not findings)", "Shared values across evidence", "How each finding was produced", F.SPRAY_IP):
            self.assertIn(txt, page)
        try:
            self.assertTrue(render_pdf(rep).startswith(b"%PDF-"))
        except Exception as e:                                                   # reportlab is optional (requirements/reporting.txt)
            self.assertIn("reportlab", str(e))

    def test_benign_export_has_no_findings(self):
        ts, rep = self._go(F.BENIGN)
        self.assertEqual(ts["e0.cloud"]["state"], "completed")
        self.assertEqual(rules(rep), [])

    def test_library_hunts_run_over_the_recorded_cloud_timeline(self):
        self._go(F.cloudtrail())
        al = self.case_owner()
        case_id = self.case
        got = {}
        for lid in ("cloud_logging_disabled", "cloud_privilege_grant", "cloud_signin_no_mfa", "mail_forwarding_rule"):
            h = self.svc.create_hunt(al, case_id, "", "library", library_id=lid)
            got[lid] = self.svc.run_hunt(al, h["id"])
        self.assertEqual({k: v["status"] for k, v in got.items()},
                         {"cloud_logging_disabled": "matches", "cloud_privilege_grant": "matches", "cloud_signin_no_mfa": "matches",
                          "mail_forwarding_rule": "no_data"})                  # no mail events in a CloudTrail export: no_data, never "no matches"
        self.assertEqual(got["cloud_privilege_grant"]["match_count"], 3)      # CreateUser, AttachUserPolicy, CreateAccessKey
        self.assertEqual(got["cloud_signin_no_mfa"]["match_count"], 1)        # u3 after the spray

    def test_plan_without_cloud_logs_is_refused_explicitly(self):
        self.start()
        real = self.svc.license_state
        self.svc.license_state = lambda: {**real(), "features": ["dfir", "malware", "reporting", "incident_response", "threat_hunting"],
                                          "license": {"plan": "individual"}}      # entitlement evaluation itself is covered by the licensing tests
        try:
            ev = self.upload(F.cloudtrail(), "ct.json")
            rid = self.investigate(ev).json()["id"]
            self.runner().run_request(rid)
            t = self.tasks_of(rid)["e0.cloud"]
            self.assertEqual(t["state"], "failed")                       # refused on the server, recorded as a failure: never shown as "no findings"
            self.assertIn("does not include cloud log forensics", t["error_message"])
        finally:
            self.svc.license_state = real


if __name__ == "__main__":
    unittest.main()
