"""Threat hunting: IOC parsing, the query language, the hunt library, and hunts run at the service level over a REAL engine investigation of a
synthetic auth log (no fixture results are injected). Covers no_data vs no_matches, definition snapshots, conclusions, escalation, case
scoping, ATT&CK coverage and the audit trail. Synthetic data only."""
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from support import DEV_USERS, force_remove  # noqa: E402

from argus_core import hunting as H  # noqa: E402
from argus_core.devauth import DevIdentityAuthenticator  # noqa: E402
from argus_core.errors import AuthorizationError, ValidationError  # noqa: E402
from argus_core.service import EvidenceService  # noqa: E402

AUTH_LOG = ("2025-11-28T10:00:01+00:00 web1 sshd[11]: Failed password for root from 203.0.113.7 port 4000 ssh2\n"
            "2025-11-28T10:00:05+00:00 web1 sshd[11]: Accepted password for deploy from 203.0.113.7 port 4001 ssh2\n"
            "2025-11-28T10:01:00+00:00 web1 sudo: deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; COMMAND=/bin/bash\n"
            "2025-11-28T10:02:00+00:00 web1 useradd[99]: new user: name=backdoor, UID=1001, GID=1001, home=/home/backdoor, shell=/bin/bash\n")


def rec(source, typ, fields, ref=None):
    return {"source": source, "type": typ, "fields": fields, "evidence_ids": ["e1"], "ref": ref or {}, "time_utc": None, "summary": ""}


class IocParsing(unittest.TestCase):
    def test_csv_accepts_reports_and_merges(self):
        out = H.parse_iocs("csv", "type,value,note\nsha256," + "A" * 64 + ",x\nsha256," + "a" * 64 + "\nip,10.0.0.300\nip,203.0.113.7\n"
                                  "colour,blue\nonlyone\n# comment\n")
        self.assertEqual([(i["type"], i["value"]) for i in out["iocs"]], [("ip", "203.0.113.7"), ("sha256", "a" * 64)])
        reasons = {u["entry"]: u["reason"] for u in out["unsupported"]}
        self.assertEqual(set(reasons), {"line 4", "line 6", "line 7"})        # bad ip, unknown type, missing value: all listed

    def test_stix_only_simple_equality(self):
        bundle = {"type": "bundle", "objects": [
            {"type": "indicator", "id": "indicator--1", "pattern_type": "stix", "pattern": "[file:hashes.'SHA-256' = '" + "b" * 64 + "']"},
            {"type": "indicator", "id": "indicator--2", "pattern_type": "stix", "pattern": "[ipv4-addr:value = '198.51.100.1']"},
            {"type": "indicator", "id": "indicator--3", "pattern_type": "stix",
             "pattern": "[ipv4-addr:value = '1.1.1.1'] AND [domain-name:value = 'x.example']"},
            {"type": "indicator", "id": "indicator--4", "pattern_type": "sigma", "pattern": "title: x"},
            {"type": "malware", "id": "malware--1"}]}
        out = H.parse_iocs("stix", json.dumps(bundle))
        self.assertEqual({(i["type"], i["value"]) for i in out["iocs"]}, {("sha256", "b" * 64), ("ip", "198.51.100.1")})
        self.assertEqual({u["entry"] for u in out["unsupported"]}, {"indicator--3", "indicator--4"})

    def test_misp_types(self):
        ev = {"Event": {"Attribute": [{"uuid": "u1", "type": "domain", "value": "Evil.Example"}, {"uuid": "u2", "type": "regkey", "value": "HKLM\\x"},
                                      {"uuid": "u3", "type": "target-user", "value": "backdoor"}]}}
        out = H.parse_iocs("misp", json.dumps(ev))
        self.assertEqual({(i["type"], i["value"]) for i in out["iocs"]}, {("domain", "evil.example"), ("user", "backdoor")})
        self.assertEqual([u["entry"] for u in out["unsupported"]], ["u2"])

    def test_refusals(self):
        for fmt, content in (("csv", ""), ("xml", "x"), ("stix", "{}"), ("misp", "[1]"), ("stix", "not json"), ("csv", "colour,blue\n")):
            with self.subTest(fmt=fmt, content=content), self.assertRaises(ValidationError):
                H.parse_iocs(fmt, content)


class QueryLanguage(unittest.TestCase):
    def test_validation_refuses_what_it_cannot_evaluate(self):
        bad = [{"source": "event", "type": "x", "all": [{"field": "kind", "op": "regex", "value": ".*"}]},
               {"source": "artifact", "type": "file", "all": [{"field": "no_such_attr", "op": "exists"}]},
               {"source": "artifact", "type": "no_such_type", "all": [{"field": "name", "op": "exists"}]},
               {"source": "event", "type": "x", "all": [], },
               {"source": "event", "type": "x", "all": [{"field": "kind", "op": "eq", "value": "a"}], "any": []},
               {"source": "event", "type": "a*b", "all": [{"field": "kind", "op": "exists"}]},
               {"source": "event", "type": "x", "all": [{"field": "kind", "op": "cidr", "value": "not-a-net"}]},
               {"source": "event", "type": "x", "all": [{"field": "kind", "op": "gte", "value": "5"}]},
               {"source": "event", "type": "x", "all": [{"field": "kind", "op": "exists", "value": 1}]},
               {"source": "event", "type": "x", "all": [{"field": "kind", "op": "eq", "value": "a", "case": "upper"}]},
               {"source": "process", "type": "x", "all": [{"field": "kind", "op": "exists"}]}]
        for q in bad:
            with self.subTest(q=q), self.assertRaises(ValidationError):
                H.validate_query(q)

    def test_operators(self):
        r = rec("event", "auth.ssh_accepted", {"kind": "auth.ssh_accepted", "data": {"ip": "10.1.2.3", "user": "Deploy", "count": 7}})
        cases = [({"field": "data.ip", "op": "cidr", "value": "10.0.0.0/8"}, True), ({"field": "data.ip", "op": "cidr", "value": "192.168.0.0/16"}, False),
                 ({"field": "data.user", "op": "eq", "value": "deploy", "case": "insensitive"}, True),
                 ({"field": "data.user", "op": "eq", "value": "deploy"}, False), ({"field": "data.count", "op": "gte", "value": 5}, True),
                 ({"field": "data.count", "op": "lte", "value": 5}, False), ({"field": "data.missing", "op": "exists"}, False),
                 ({"field": "kind", "op": "startswith", "value": "auth."}, True), ({"field": "data.user", "op": "in", "value": ["Deploy", "x"]}, True)]
        for cond, want in cases:
            q = H.validate_query({"source": "event", "type": "auth.*", "all": [cond]})
            with self.subTest(cond=cond):
                self.assertEqual(bool(H.run_query(q, [r])["matches"]), want)

    def test_no_data_is_not_no_matches(self):
        d = {"kind": "query", "query": {"source": "event", "type": "win.log_cleared", "all": [{"field": "kind", "op": "exists"}]}}
        self.assertEqual(H.execute(d, [rec("event", "auth.sudo", {"kind": "auth.sudo"})])["status"], "no_data")
        self.assertEqual(H.execute(d, [rec("event", "win.log_cleared", {"kind": "win.log_cleared"})])["status"], "matches")
        d["query"]["all"] = [{"field": "kind", "op": "eq", "value": "other"}]
        self.assertEqual(H.execute(d, [rec("event", "win.log_cleared", {"kind": "win.log_cleared"})])["status"], "no_matches")

    def test_ioc_assurance(self):
        recs = [rec("event", "auth.ssh_accepted", {"kind": "x", "description": "", "data": {"ip": "203.0.113.7"}}),
                rec("finding", "x", {"title": "", "detail": "contacted https://evil.example/a", "data": {}})]
        out = H.run_iocs([{"type": "ip", "value": "203.0.113.7", "note": ""}, {"type": "url", "value": "https://evil.example/a", "note": ""}], recs)
        self.assertEqual(sorted(m["assurance"] for m in out["matches"]), ["exact", "text"])
        self.assertEqual(out["iocs_matched"], 2)


class Library(unittest.TestCase):
    def test_every_shipped_hunt_validates_with_its_examples(self):
        lib = H.load_library()
        self.assertGreaterEqual(len(lib), 13)
        self.assertLessEqual({"cloud_logging_disabled", "cloud_signin_no_mfa", "mail_forwarding_rule", "cloud_privilege_grant"}, set(lib))
        for hid, e in lib.items():
            self.assertRegex(e["sha256"], r"^[0-9a-f]{64}$")
            self.assertTrue(e["hunt"]["attack"], hid)

    def test_a_hunt_whose_example_fails_is_refused(self):
        h = dict(H.load_library()["sudo_use"]["hunt"])
        h["validation"] = {"positive": [{"fields": {"kind": "auth.ssh_accepted"}}], "negative": [{"fields": {"kind": "x"}}]}
        with self.assertRaises(ValidationError):
            H.validate_library_hunt(h, "t")
        h2 = dict(H.load_library()["sudo_use"]["hunt"], extra=1)
        with self.assertRaises(ValidationError):
            H.validate_library_hunt(h2, "t")


class HuntService(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp(prefix="argus-hunt-"))
        cls.auth = DevIdentityAuthenticator([dict(u) for u in DEV_USERS])
        cls.svc = EvidenceService.open(cls.tmp / "data", cls.auth)
        a = cls.auth.authenticate
        cls.ex, cls.ex2, cls.ad = a({"username": "examiner1"}), a({"username": "examiner2"}), a({"username": "admin1"})
        cls.case = cls.svc.create_case(cls.ex, "Hunt case")
        src = cls.tmp / "auth.log"
        src.write_text(AUTH_LOG)
        cls.ev = cls.svc.ingest(cls.ex, cls.case.id, src)

    @classmethod
    def tearDownClass(cls):
        force_remove(cls.tmp)

    def investigate(self):
        if not getattr(type(self), "_done", False):
            self.svc.submit_investigation(self.ex, self.case.id, [self.ev.id])
            self.assertEqual(self.svc.engine_run_pending(self.ex, 1)[0]["status"], "completed")
            type(self)._done = True

    def test_01_no_data_before_investigation(self):
        h = self.svc.create_hunt(self.ex, self.case.id, "", "library", library_id="sudo_use")
        r = self.svc.run_hunt(self.ex, h["id"])
        self.assertEqual((r["status"], r["match_count"]), ("no_data", 0))
        self.assertEqual(r["result"]["coverage"]["missing"], [{"source": "event", "type": "auth.sudo", "records": 0}])
        self.assertIn("No matches' only means", r["result"]["notes"])

    def test_02_library_hunt_over_real_investigation(self):
        self.investigate()
        h = self.svc.create_hunt(self.ex, self.case.id, "", "library", library_id="sudo_use")
        self.assertEqual(h["definition"]["library_id"], "sudo_use")
        self.assertEqual(h["definition"]["sha256"], H.load_library()["sudo_use"]["sha256"])
        self.assertEqual(h["attack"], ["T1548.003"])
        r = self.svc.run_hunt(self.ex, h["id"])
        self.assertEqual((r["status"], r["match_count"]), ("matches", 1), r["result"])
        m = r["result"]["matches"][0]
        self.assertEqual((m["type"], m["evidence_ids"], m["assurance"]), ("auth.sudo", [self.ev.id], "exact"))
        self.assertEqual(m["time_utc"], "2025-11-28T10:01:00Z")
        self.assertEqual(len(r["result"]["engine_requests"]), 1)

    def test_03_windows_hunt_on_linux_data_is_no_data(self):
        self.investigate()
        h = self.svc.create_hunt(self.ex, self.case.id, "", "library", library_id="log_cleared")
        self.assertEqual(self.svc.run_hunt(self.ex, h["id"])["status"], "no_data")
        h = self.svc.create_hunt(self.ex, self.case.id, "", "library", library_id="account_created")
        r = self.svc.run_hunt(self.ex, h["id"])
        self.assertEqual((r["status"], r["match_count"]), ("matches", 1))
        self.assertEqual(r["result"]["coverage"]["missing"][0]["type"], "win.account_created")     # partial coverage is reported

    def test_04_ioc_hunt(self):
        self.investigate()
        s = self.svc.import_ioc_set(self.ex, self.case.id, "intel feed", "csv",
                                    "ip,203.0.113.7,scanner\nuser,BACKDOOR\nsha256," + "c" * 64 + "\nregkey,HKLM\\x\n")
        self.assertEqual(len(s["iocs"]), 3)
        self.assertEqual(s["unsupported"][0]["entry"], "line 4")
        self.assertRegex(s["source_sha256"], r"^[0-9a-f]{64}$")
        h = self.svc.create_hunt(self.ex, self.case.id, "Feed sweep", "ioc", ioc_set_id=s["id"], attack=["T1078"])
        r = self.svc.run_hunt(self.ex, h["id"])
        self.assertEqual(r["status"], "matches")
        self.assertEqual(r["result"]["iocs_matched"], 2)                  # ip and user; the hash is absent
        observed = {x["observed"] for m in r["result"]["matches"] for x in m["matched"]}
        self.assertTrue({"203.0.113.7", "backdoor"} <= observed)

    def test_05_query_hunt_and_refusals(self):
        self.investigate()
        q = {"source": "event", "type": "auth.*", "all": [{"field": "data.ip", "op": "cidr", "value": "203.0.113.0/24"}]}
        h = self.svc.create_hunt(self.ex, self.case.id, "External SSH", "query", "Logins from the scanner range", query=q)
        self.assertEqual(self.svc.run_hunt(self.ex, h["id"])["match_count"], 1)
        with self.assertRaises(ValidationError):
            self.svc.create_hunt(self.ex, self.case.id, "x", "query", query={"source": "event", "type": "x", "all": [{"field": "a", "op": "regex"}]})
        with self.assertRaises(ValidationError):
            self.svc.create_hunt(self.ex, self.case.id, "x", "query", query=q, library_id="sudo_use")     # mixed sources
        with self.assertRaises(ValidationError):
            self.svc.create_hunt(self.ex, self.case.id, "x", "library", library_id="nope")
        with self.assertRaises(ValidationError):
            self.svc.create_hunt(self.ex, self.case.id, "x", "query", query=q, attack=["not-an-id"])

    def test_06_lifecycle_conclude_reopen_escalate(self):
        self.investigate()
        h = self.svc.create_hunt(self.ex, self.case.id, "", "library", library_id="sudo_use")
        with self.assertRaises(ValidationError):
            self.svc.conclude_hunt(self.ex, h["id"], "confirmed", "seen")                # no run yet
        self.svc.run_hunt(self.ex, h["id"])
        with self.assertRaises(ValidationError):
            self.svc.conclude_hunt(self.ex, h["id"], "confirmed", "")                    # rationale required
        c = self.svc.conclude_hunt(self.ex, h["id"], "confirmed", "deploy elevated to root after the external login")
        self.assertEqual((c["state"], c["conclusion"]), ("concluded", "confirmed"))
        with self.assertRaises(ValidationError):
            self.svc.run_hunt(self.ex, h["id"])
        self.assertEqual(self.svc.reopen_hunt(self.ex, h["id"], "check other hosts")["state"], "open")
        self.svc.add_hunt_note(self.ex, h["id"], "web2 logs requested")
        e = self.svc.escalate_hunt(self.ex, h["id"], "high", "p2")
        inc = self.svc.get_incident(self.ex, e["incident_id"])
        self.assertEqual((inc["category"], inc["case_id"]), ("hunt", self.case.id))
        self.assertIn("1 match(es)", inc["summary"])
        with self.assertRaises(ValidationError):
            self.svc.escalate_hunt(self.ex, h["id"], "high", "p2")
        self.assertEqual([n["text"] for n in self.svc.get_hunt(self.ex, h["id"])["notes"]], ["Reopened: check other hosts", "web2 logs requested"])

    def test_07_case_scoping(self):
        h = self.svc.create_hunt(self.ex, self.case.id, "", "library", library_id="sudo_use")
        run = self.svc.run_hunt(self.ex, h["id"])
        for call in (lambda: self.svc.get_hunt(self.ex2, h["id"]), lambda: self.svc.run_hunt(self.ex2, h["id"]),
                     lambda: self.svc.get_hunt_run(self.ex2, run["id"]), lambda: self.svc.list_case_hunts(self.ex2, self.case.id),
                     lambda: self.svc.get_hunt(self.ad, h["id"])):
            with self.assertRaises(AuthorizationError):
                call()
        self.assertNotIn(h["id"], [x["id"] for x in self.svc.list_my_hunts(self.ex2)])
        other = self.svc.create_case(self.ex2, "Other case")
        s = self.svc.import_ioc_set(self.ex2, other.id, "s", "csv", "ip,198.51.100.9\n")
        with self.assertRaises(AuthorizationError):
            self.svc.get_ioc_set(self.ex, s["id"])
        self.svc.grant_case_access(self.ex, self.case.id, self.ex2.subject_id)
        with self.assertRaises(ValidationError):
            self.svc.create_hunt(self.ex2, self.case.id, "cross", "ioc", ioc_set_id=s["id"])    # another case's IOC set

    def test_08_attack_coverage_and_audit(self):
        self.investigate()
        h = self.svc.create_hunt(self.ex, self.case.id, "", "library", library_id="sudo_use")
        self.svc.run_hunt(self.ex, h["id"])
        cov = self.svc.attack_coverage(self.ex, self.case.id)
        self.assertIn("T1548.003", cov["techniques"])
        self.assertIn("matches", [x["status"] for x in cov["techniques"]["T1548.003"]["hunts"]])
        self.assertIn("not evidence", cov["note"])
        acts = {e.payload["action"] for e in self.svc.repo.audit_chain()}
        for a in ("hunt.created", "hunt.run", "hunt.ioc_set_imported", "hunt.concluded", "hunt.reopened", "hunt.note", "hunt.escalated"):
            self.assertIn(a, acts)

    def test_09_append_only(self):
        import sqlite3
        con = sqlite3.connect(self.svc.repo.db_path)
        self.addCleanup(con.close)
        for sql in ("UPDATE hunts SET title='x'", "DELETE FROM hunt_runs", "UPDATE ioc_sets SET name='x'", "DELETE FROM hunt_events"):
            with self.subTest(sql=sql), self.assertRaises(sqlite3.DatabaseError):
                con.execute(sql)

    def test_10_unlicensed_production_can_read_but_not_hunt(self):
        from argus_core.licensing import LicenseError
        h = self.svc.create_hunt(self.ex, self.case.id, "", "library", library_id="sudo_use")
        ro = EvidenceService.open(self.tmp / "data", self.auth, license_required=True)
        self.assertEqual(ro.get_hunt(self.ex, h["id"])["id"], h["id"])
        self.assertTrue(ro.hunt_library(self.ex))
        for call in (lambda: ro.run_hunt(self.ex, h["id"]), lambda: ro.create_hunt(self.ex, self.case.id, "", "library", library_id="sudo_use"),
                     lambda: ro.import_ioc_set(self.ex, self.case.id, "s", "csv", "ip,198.51.100.1\n")):
            with self.assertRaises(LicenseError):
                call()


if __name__ == "__main__":
    unittest.main()
