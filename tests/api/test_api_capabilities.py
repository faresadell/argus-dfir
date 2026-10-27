"""GET /v1/capabilities over REAL HTTP: the shipped registry, and fail-closed behaviour when the registry is missing or inconsistent. The registry is
advisory: its absence returns HTTP 200 with `capabilities: []`, must never take other functions down, and must never hide unrelated API errors."""
import json
import os
import shutil
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from support_api import ApiTestCase  # noqa: E402

CAP = Path(__file__).resolve().parents[2] / "capabilities"


class CapabilitiesApi(ApiTestCase):
    def setUp(self):
        self.old = os.environ.get("ARGUS_CAPABILITY_DIR")
        self.d = self.tmp / "capdir"
        if self.d.exists():
            shutil.rmtree(self.d)
        shutil.copytree(CAP, self.d)
        os.environ["ARGUS_CAPABILITY_DIR"] = str(self.d)

    def tearDown(self):
        if self.old is None:
            os.environ.pop("ARGUS_CAPABILITY_DIR", None)
        else:
            os.environ["ARGUS_CAPABILITY_DIR"] = self.old

    def get(self, who="alice"):
        return self.call("GET", "/v1/capabilities", who)

    def test_requires_authentication(self):
        self.assertEqual(self.call("GET", "/v1/capabilities").status_code, 401)
        self.assertEqual(self.call("GET", "/v1/capabilities", token="not-a-token").status_code, 401)

    def test_shipped_registry(self):
        r = self.get()
        self.assertEqual(r.status_code, 200, r.text)
        j = r.json()
        self.assertEqual((j["registry"]["state"], j["registry"]["problems"]), ("available", []))
        self.assertEqual(len(j["registry"]["registry_sha256"]), 64)
        self.assertEqual(sorted(c["capability"] for c in j["capabilities"]),
                         ["disk.sleuthkit.fls_listing", "disk.sleuthkit_fls_partition.listing", "disk.sleuthkit_mmls.mbr_table",
                          "metadata.exiftool.extract", "structure.qpdf.json"])
        for c in j["capabilities"]:
            self.assertEqual((c["status"], c["declared_ceiling"]), ("tested", "tested"), c["capability"])
            self.assertTrue(c["limitations"])
        self.assertNotIn(str(CAP), r.text)                                          # no server paths

    def test_explanations_describe_the_actual_evidence_basis_and_never_claim_partial(self):
        j = self.get().json()
        for c in j["capabilities"]:
            self.assertEqual(c["derived_status"], "tested", c["capability"])               # the evidence itself does not reach `partial`
            codes = [x["code"] for x in c["reasons"]]
            self.assertIn("no_parity_test", codes, c["capability"])
            self.assertNotIn("ceiling_applied", codes, c["capability"])                     # nothing was capped: the evidence is what limits it
            b = c["evidence_basis"]
            self.assertEqual((b["golden_regression"], b["independent_ground_truth"], b["parity"]), (1, 0, 0), c["capability"])
            self.assertGreaterEqual(b["builder_ground_truth"] + b["computed_ground_truth"], 1, c["capability"])
            self.assertTrue(c["observed_tool_versions"], c["capability"])
        text = json.dumps(j["capabilities"])
        self.assertNotIn('"partial"', text)
        self.assertNotIn('"supported"', text)
        qpdf = [c for c in j["capabilities"] if c["capability"] == "structure.qpdf.json"][0]
        self.assertTrue(qpdf["observed_tool_versions"][0].startswith("qpdf="))
        self.assertEqual(qpdf["fixture_tool_versions"], ["11.9.0"])                         # the fixtures' declared version stays a separate field

    def test_missing_registry_is_200_with_no_capabilities_and_says_why(self):
        shutil.rmtree(self.d)
        r = self.get()
        self.assertEqual(r.status_code, 200, r.text)
        j = r.json()
        self.assertEqual(j["capabilities"], [])
        self.assertEqual(j["registry"]["state"], "unavailable")
        self.assertTrue(j["registry"]["problems"])
        self.assertNotIn(str(self.d), r.text)

    def test_every_inconsistency_gives_empty_capabilities(self):
        cases = {
            "registry.json edited": lambda: (self.d / "registry.json").write_text((self.d / "registry.json").read_text().replace('"tested"', '"supported"', 1)),
            "evidence edited": lambda: (self.d / "evidence.json").write_text((self.d / "evidence.json").read_text().replace("passed", "failed", 1)),
            "sha file wrong": lambda: (self.d / "registry.sha256").write_text("0" * 64 + "  registry.json\n"),
            "registry invalid": lambda: (self.d / "registry.json").write_text("not json"),
            "sha file missing": lambda: (self.d / "registry.sha256").unlink(),
        }
        for name, mutate in cases.items():
            shutil.rmtree(self.d)
            shutil.copytree(CAP, self.d)
            mutate()
            r = self.get()
            self.assertEqual(r.status_code, 200, name)
            self.assertEqual((r.json()["capabilities"], r.json()["registry"]["state"]), ([], "unavailable"), name)

    def test_unavailable_registry_does_not_hide_unrelated_errors_or_break_other_functions(self):
        shutil.rmtree(self.d)
        self.assertEqual(self.get().status_code, 200)

        r = self.call("GET", "/v1/cases/no-such-case", "alice")
        self.assertIn(r.status_code, (403, 404))                                    # a real authorization/not-found error, not a 200
        self.assertEqual(self.call("GET", "/v1/cases/no-such-case").status_code, 401)   # unauthenticated stays 401
        self.assertEqual(self.call("GET", "/v1/capabilities").status_code, 401)          # ... also on the registry endpoint itself
        self.assertEqual(self.call("POST", "/v1/cases", "alice", json={"name": ""}).status_code, 422)   # validation errors still surface
        self.assertEqual(self.call("GET", "/v1/tools", "alice").status_code, 200)
        c = self.call("POST", "/v1/cases", "alice", json={"name": "still works", "description": ""})
        self.assertEqual(c.status_code, 201, c.text)
        self.assertEqual(self.call("GET", f"/v1/cases/{c.json()['id']}", "alice").status_code, 200)

    def test_recovers_without_restart_when_the_registry_is_restored(self):
        shutil.rmtree(self.d)
        self.assertEqual(self.get().json()["registry"]["state"], "unavailable")
        shutil.copytree(CAP, self.d)
        self.assertEqual(self.get().json()["registry"]["state"], "available")

    def test_openapi_documents_the_endpoint(self):
        spec = self.call("GET", "/v1/openapi.json").json()
        self.assertIn("get", spec["paths"]["/v1/capabilities"])


if __name__ == "__main__":
    unittest.main()
