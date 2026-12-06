"""scripts/sbom.py: CycloneDX structure, package URLs, hashes, licences copied as declared (never guessed), dev dependencies excluded."""
import base64
import hashlib
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("sbom", ROOT / "scripts" / "sbom.py")
sbom = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sbom)

DIGEST = hashlib.sha512(b"pkg").digest()
LOCK = {"lockfileVersion": 3, "packages": {
    "": {"name": "argus-web", "version": "0.1.0"},
    "node_modules/next": {"version": "16.5.0", "resolved": "https://registry.npmjs.org/next/-/next-16.5.0.tgz",
                          "integrity": "sha512-" + base64.b64encode(DIGEST).decode(), "license": "MIT"},
    "node_modules/@scope/lib": {"version": "1.0.0", "optional": True},
    "node_modules/typescript": {"version": "5.9.0", "dev": True, "license": "Apache-2.0"},
}}
INV = {"python": [{"name": "Starlette", "version": "1.10.0", "expression": "BSD-3-Clause"},
                  {"name": "zope.interface", "version": "7.0", "names": ["Zope Public License"]},
                  {"name": "nolicence", "version": "0.1"}],
       "deb": [{"name": "libc6", "version": "2.41-12", "arch": "amd64"}],
       "runtimes": [{"name": "cpython", "version": "3.13.18"}],
       "os": {"id": "debian", "version_id": "13"}}
APK = "P:musl\nV:1.2.5-r10\nA:x86_64\nL:MIT\n\nP:busybox\nV:1.37.0-r19\nA:x86_64\nL:GPL-2.0-only\n"


class Sbom(unittest.TestCase):
    def doc(self):
        with tempfile.TemporaryDirectory() as d:
            lock, inv, apk = Path(d, "lock.json"), Path(d, "inv.json"), Path(d, "apk.json")
            lock.write_text(json.dumps(LOCK))
            inv.write_text(json.dumps(INV))
            apk.write_text(json.dumps(sbom.apk_inventory(APK, 'ID=alpine\nVERSION_ID=3.22.2\n', [{"name": "node", "version": "22.23.5"}])))
            return sbom.build("argus", "1.2.3", [("api-image", str(inv)), ("web-image", str(apk))], [("web-console", str(lock))],
                              "2026-12-05T00:00:00Z")

    def by_name(self, name):
        return [c for c in self.doc()["components"] if c["name"] == name]

    def test_document_header(self):
        d = self.doc()
        self.assertEqual((d["bomFormat"], d["specVersion"], d["version"]), ("CycloneDX", "1.5", 1))
        self.assertRegex(d["serialNumber"], r"^urn:uuid:[0-9a-f-]{36}$")
        self.assertEqual(d["metadata"]["component"]["version"], "1.2.3")
        refs = [c["bom-ref"] for c in d["components"]]
        self.assertEqual(len(refs), len(set(refs)))

    def test_npm_production_only_with_integrity_hash(self):
        self.assertEqual(self.by_name("typescript"), [], "development dependencies are not shipped")
        nxt, = self.by_name("next")
        self.assertEqual(nxt["purl"], "pkg:npm/next@16.5.0")
        self.assertEqual(nxt["hashes"], [{"alg": "SHA-512", "content": DIGEST.hex()}])
        self.assertEqual(nxt["licenses"], [{"expression": "MIT"}])
        lib, = self.by_name("@scope/lib")
        self.assertEqual(lib["purl"], "pkg:npm/%40scope/lib@1.0.0")
        self.assertEqual(lib["scope"], "optional")
        self.assertNotIn("licenses", lib, "no licence declared: none invented")

    def test_python_deb_apk_runtimes(self):
        st, = self.by_name("Starlette")
        self.assertEqual(st["purl"], "pkg:pypi/starlette@1.10.0")
        self.assertEqual(self.by_name("zope.interface")[0]["purl"], "pkg:pypi/zope-interface@7.0")
        self.assertEqual(self.by_name("zope.interface")[0]["licenses"], [{"license": {"name": "Zope Public License"}}])
        self.assertNotIn("licenses", self.by_name("nolicence")[0])
        self.assertEqual(self.by_name("libc6")[0]["purl"], "pkg:deb/debian/libc6@2.41-12?arch=amd64&distro=debian-13")
        bb, = self.by_name("busybox")
        self.assertEqual(bb["purl"], "pkg:apk/alpine/busybox@1.37.0-r19?arch=x86_64&distro=alpine-3.22.2")
        self.assertEqual(bb["licenses"], [{"expression": "GPL-2.0-only"}])
        self.assertEqual(self.by_name("node")[0]["type"], "platform")
        self.assertEqual(self.by_name("cpython")[0]["purl"], "pkg:generic/cpython@3.13.18")

    def test_old_lockfile_refused(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d, "lock.json")
            p.write_text(json.dumps({"lockfileVersion": 1, "dependencies": {}}))
            with self.assertRaises(SystemExit):
                sbom.npm_components(p, "x")

    def test_real_lockfile(self):
        comps = sbom.npm_components(ROOT / "apps/web/package-lock.json", "web-console")
        lock = json.loads((ROOT / "apps/web/package-lock.json").read_text())
        dev = {k.rsplit("node_modules/", 1)[-1] for k, v in lock["packages"].items() if v.get("dev")}
        self.assertTrue(comps)
        self.assertFalse(dev & {c["name"] for c in comps})
        self.assertTrue(all(c.get("hashes") for c in comps), "every shipped npm package carries its lockfile integrity hash")

    def test_inventory_of_this_interpreter(self):
        inv = sbom.inventory()
        self.assertTrue(inv["python"])
        self.assertEqual(inv["runtimes"][0]["name"], "cpython")


if __name__ == "__main__":
    unittest.main()
