"""Case-level isolation: a principal that is not a member of a case can do nothing with its objects, and cannot even
tell whether an id exists. Every case-scoped service operation is exercised."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from support import ServiceTestCase  # noqa: E402

from argus_core.errors import AuthenticationError, AuthorizationError, ValidationError  # noqa: E402

GHOST = "00000000-0000-0000-0000-000000000000"


class Isolation(ServiceTestCase):
    def setUp(self):
        super().setUp()
        self.add_phase3_fixtures()
        # examiner2 was granted by the test base and authored the fixture finding; make them an outsider now
        self.svc.revoke_case_access(self.examiner, self.case.id, "u-ex2")
        self.outsider = self.examiner2

    def audit(self):
        return [e.payload for e in self.svc.repo.audit_chain()]

    def scoped_calls(self, p, case, rec, run, finding, report):
        s = self.svc
        return {
            "get_case": lambda: s.get_case(p, case),
            "list_evidence": lambda: s.list_evidence(p, case),
            "ingest": lambda: s.ingest(p, case, self.src_file),
            "verify": lambda: s.verify(p, rec),
            "open_for_analysis": lambda: s.open_for_analysis(p, rec, "x"),
            "custody_log": lambda: s.custody_log(p, rec),
            "verify_custody_chain": lambda: s.verify_custody_chain(p, rec),
            "run_analysis": lambda: s.run_analysis(p, rec),
            "list_runs": lambda: s.list_runs(p, rec),
            "get_observations": lambda: s.get_observations(p, run),
            "create_finding": lambda: s.create_finding(p, case, "t", "d", "hypothesis"),
            "review_finding": lambda: s.review_finding(p, finding, "confirmed"),
            "list_findings": lambda: s.list_findings(p, case),
            "generate_report": lambda: s.generate_report(p, case),
            "get_report": lambda: s.get_report(p, report),
            "list_reports": lambda: s.list_reports(p, case),
            "render_report_pdf": lambda: s.render_report_pdf(p, report),
            "grant_case_access": lambda: s.grant_case_access(p, case, "u-x"),
            "case_members": lambda: s.case_members(p, case),
        }

    def test_non_member_is_denied_everywhere_and_ids_cannot_be_probed(self):
        real = self.scoped_calls(self.outsider, self.case.id, self.rec.id, self.run.id, self.finding.id, self.report.id)
        ghost = self.scoped_calls(self.outsider, GHOST, GHOST, GHOST, GHOST, GHOST)
        for name in real:
            with self.subTest(op=name):
                before = len(self.audit())
                with self.assertRaises(AuthorizationError) as a:
                    real[name]()
                with self.assertRaises(AuthorizationError) as b:
                    ghost[name]()
                self.assertEqual(str(a.exception), str(b.exception), "unknown id must look like no-access")
                self.assertNotIn("Synthetic case", str(a.exception))
                new = self.audit()[before:]
                self.assertEqual([e["action"] for e in new], ["authz_denied"] * 2)
                self.assertEqual({e["actor"] for e in new}, {self.outsider.actor_id})

    def test_nothing_changed_by_the_denied_calls(self):
        before = (len(self.svc.custody_log(self.examiner, self.rec.id)), len(self.svc.list_findings(self.examiner, self.case.id)),
                  len(self.svc.list_reports(self.examiner, self.case.id)), self.svc.case_members(self.examiner, self.case.id))
        for fn in self.scoped_calls(self.outsider, self.case.id, self.rec.id, self.run.id, self.finding.id, self.report.id).values():
            try:
                fn()
            except AuthorizationError:
                pass
        after = (len(self.svc.custody_log(self.examiner, self.rec.id)), len(self.svc.list_findings(self.examiner, self.case.id)),
                 len(self.svc.list_reports(self.examiner, self.case.id)), self.svc.case_members(self.examiner, self.case.id))
        self.assertEqual(before, after)

    def test_list_cases_shows_only_member_cases(self):
        mine = self.svc.create_case(self.outsider, "outsider's own case")
        self.assertEqual([c.id for c in self.svc.list_cases(self.outsider)], [mine.id])
        self.assertEqual([c.id for c in self.svc.list_cases(self.examiner)], [self.case.id])

    def test_grant_gives_access_and_revoke_takes_it_away_immediately(self):
        self.svc.grant_case_access(self.examiner, self.case.id, "u-ex2")
        self.svc.list_findings(self.outsider, self.case.id)
        self.svc.get_observations(self.outsider, self.run.id)
        self.svc.revoke_case_access(self.examiner, self.case.id, "u-ex2")
        with self.assertRaises(AuthorizationError):
            self.svc.list_findings(self.outsider, self.case.id)
        with self.assertRaises(AuthorizationError):
            self.svc.get_observations(self.outsider, self.run.id)

    def test_access_changes_are_audited_with_the_acting_principal(self):
        acts = [(e["action"], e["actor"], e["details"].get("subject")) for e in self.audit()
                if e["action"].startswith("case_access")]
        self.assertIn(("case_access_granted", self.examiner.actor_id, "user:u-ex2"), acts)
        self.assertIn(("case_access_revoked", self.examiner.actor_id, "user:u-ex2"), acts)

    def test_only_owner_or_admin_may_change_membership(self):
        self.svc.grant_case_access(self.examiner, self.case.id, "u-ex2")  # examiner2 is now a member...
        with self.assertRaises(AuthorizationError):  # ...but not the owner
            self.svc.grant_case_access(self.examiner2, self.case.id, "u-friend")
        with self.assertRaises(AuthorizationError):
            self.svc.revoke_case_access(self.examiner2, self.case.id, "u-ex1")
        self.svc.grant_case_access(self.admin, self.case.id, "u-friend")  # admin administers access
        self.assertIn("user:u-friend", self.svc.case_members(self.admin, self.case.id))

    def test_creator_cannot_be_locked_out(self):
        with self.assertRaises(ValidationError):
            self.svc.revoke_case_access(self.admin, self.case.id, "u-ex1")
        self.assertIn(self.examiner.actor_id, self.svc.case_members(self.examiner, self.case.id))

    def test_membership_values_are_validated(self):
        for bad in ("", "  ", "a\nb", "x" * 200, None):
            with self.assertRaises(ValidationError):
                self.svc.grant_case_access(self.examiner, self.case.id, bad)

    def test_admin_has_oversight_but_cannot_read_or_analyse(self):
        a = self.admin
        self.svc.verify(a, self.rec.id)
        self.svc.custody_log(a, self.rec.id)
        self.assertTrue(self.svc.verify_custody_chain(a, self.rec.id).ok)
        for fn in (lambda: self.svc.list_findings(a, self.case.id), lambda: self.svc.get_observations(a, self.run.id),
                   lambda: self.svc.run_analysis(a, self.rec.id), lambda: self.svc.open_for_analysis(a, self.rec.id, "x"),
                   lambda: self.svc.get_report(a, self.report.id), lambda: self.svc.generate_report(a, self.case.id),
                   lambda: self.svc.get_case(a, self.case.id)):
            with self.assertRaises(AuthorizationError):
                fn()

    def test_forged_principals_still_fail_first(self):
        for bad in (None, "user:u-ex1", {"roles": ["admin"]}):
            with self.assertRaises(AuthenticationError):
                self.svc.list_findings(bad, self.case.id)

    def test_cross_case_observation_citation_is_blocked(self):
        other = self.svc.create_case(self.outsider, "other")
        with self.assertRaises(ValidationError):
            self.svc.create_finding(self.outsider, other.id, "steal", "d", "observation", ["obs-fixture"])

    def test_membership_is_per_case_not_global(self):
        other = self.svc.create_case(self.outsider, "other")
        self.svc.grant_case_access(self.outsider, other.id, "u-ex1")
        self.svc.list_findings(self.examiner, other.id)  # examiner1 is a member of the other case...
        with self.assertRaises(AuthorizationError):
            self.svc.list_findings(self.outsider, self.case.id)  # ...which does not open the first case to examiner2


if __name__ == "__main__":
    unittest.main()
