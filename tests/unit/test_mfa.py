"""TOTP, recovery codes and secret sealing (argus_core.mfa). RFC 6238 test vectors; no network."""
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "core"))

from argus_core import mfa as M  # noqa: E402
from argus_core.errors import ConfigError, ValidationError  # noqa: E402

RFC_SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"      # base32 of "12345678901234567890" (RFC 6238 appendix B, SHA-1)


class Totp(unittest.TestCase):
    def test_rfc6238_vectors(self):
        for t, eight in ((59, "94287082"), (1111111109, "07081804"), (1111111111, "14050471"), (1234567890, "89005924"),
                         (2000000000, "69279037"), (20000000000, "65353130")):
            self.assertEqual(M.totp(RFC_SECRET, t, digits=8), eight, t)
            self.assertEqual(M.totp(RFC_SECRET, t), eight[2:], t)

    def test_window_and_replay(self):
        t = 1_700_000_000
        code = M.totp(RFC_SECRET, t)
        c = M.verify_totp(RFC_SECRET, code, t)
        self.assertEqual(c, t // 30)
        self.assertEqual(M.verify_totp(RFC_SECRET, code, t + 30), c)          # one step of drift accepted
        self.assertIsNone(M.verify_totp(RFC_SECRET, code, t + 61))            # two steps: refused
        self.assertIsNone(M.verify_totp(RFC_SECRET, code, t, last_counter=c))  # the same step again: refused (replay)
        self.assertIsNone(M.verify_totp(RFC_SECRET, M.totp(RFC_SECRET, t - 30), t, last_counter=c))   # an earlier step: refused

    def test_malformed_codes(self):
        for bad in ("", "12345", "1234567", "abcdef", None, 123456, "12 34 5x"):
            self.assertIsNone(M.verify_totp(RFC_SECRET, bad, 1_700_000_000), bad)
        t = 1_700_000_000
        spaced = M.totp(RFC_SECRET, t)
        self.assertIsNotNone(M.verify_totp(RFC_SECRET, spaced[:3] + " " + spaced[3:], t))

    def test_secret_and_uri(self):
        s = M.new_secret()
        self.assertEqual(len(s), 32)                 # 160 bits
        self.assertNotEqual(s, M.new_secret())
        u = M.otpauth_uri(s, "alice smith")
        self.assertTrue(u.startswith("otpauth://totp/ARGUS%3Aalice%20smith?secret=" + s))
        self.assertIn("issuer=ARGUS", u)


class Recovery(unittest.TestCase):
    def test_codes_are_unique_and_long(self):
        codes = M.new_recovery_codes()
        self.assertEqual(len(set(codes)), M.RECOVERY_COUNT)
        for c in codes:
            self.assertTrue(M.looks_like_recovery(c))
            self.assertEqual(len(c.replace("-", "")), 16)
        self.assertFalse(M.looks_like_recovery("123456"))

    def test_hash_normalises_case_and_separators(self):
        c = M.new_recovery_codes(1)[0]
        self.assertEqual(M.recovery_hash(c), M.recovery_hash(c.upper().replace("-", " ")))
        self.assertNotEqual(M.recovery_hash(c), M.recovery_hash(M.new_recovery_codes(1)[0]))


class Box(unittest.TestCase):
    def test_seal_open_bound_to_subject(self):
        b = M.SecretBox(os.urandom(32))
        s = M.new_secret()
        sealed = b.seal("user-1", s)
        self.assertNotIn(s, sealed)
        self.assertEqual(b.open("user-1", sealed), s)
        with self.assertRaises(ValidationError):
            b.open("user-2", sealed)                             # copied to another account's row: does not decrypt
        with self.assertRaises(ValidationError):
            M.SecretBox(os.urandom(32)).open("user-1", sealed)   # another key
        self.assertNotIn("key", repr(b).replace("<key hidden>", ""))

    def test_key_file_rules(self):
        d = Path(tempfile.mkdtemp())
        good = d / "k"
        good.write_text(os.urandom(32).hex() + "\n")
        os.chmod(good, 0o600)
        M.SecretBox.from_file(str(good))
        os.chmod(good, 0o640)
        with self.assertRaises(ConfigError):
            M.SecretBox.from_file(str(good))                     # group-readable
        short = d / "s"
        short.write_text("abcd")
        os.chmod(short, 0o600)
        with self.assertRaises(ConfigError):
            M.SecretBox.from_file(str(short))
        link = d / "l"
        os.chmod(good, 0o600)
        link.symlink_to(good)
        with self.assertRaises(ConfigError):
            M.SecretBox.from_file(str(link))                     # symlinks refused
        with self.assertRaises(ConfigError):
            M.SecretBox.from_file(str(d / "missing"))


if __name__ == "__main__":
    unittest.main()
