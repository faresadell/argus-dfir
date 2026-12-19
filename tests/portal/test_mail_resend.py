"""Resend transport and the branded email templates (no network: urlopen is replaced)."""
from __future__ import annotations

import json
import re
import sys
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
for sub in ("packages", "services"):
    for d in (ROOT / sub).iterdir():
        sys.path.insert(0, str(d))

from argus_portal import emails as EM  # noqa: E402
from argus_portal.config import PortalConfigError, build  # noqa: E402
from argus_portal.mail import MailError, ResendMailer, build_message  # noqa: E402

KEY = "re_" + "x" * 24


def msg(**kw):
    return build_message(sender="no-reply@ravnir.org", sender_name="Ravnir", to="ana@example.com", subject="Hi",
                         text=kw.get("text", "plain"), html=kw.get("html", "<p>html</p>"))


class ResendTests(unittest.TestCase):
    def test_posts_json_with_bearer_key_and_both_bodies(self):
        seen = {}

        def fake(req, timeout):
            seen.update(url=req.full_url, auth=req.get_header("Authorization"), body=json.loads(req.data), method=req.get_method())
            r = mock.MagicMock(); r.__enter__.return_value.read.return_value = b"{}"; return r
        with mock.patch("urllib.request.urlopen", fake):
            ResendMailer(KEY).send(msg())
        self.assertEqual(seen["url"], "https://api.resend.com/emails")
        self.assertEqual(seen["method"], "POST")
        self.assertEqual(seen["auth"], f"Bearer {KEY}")
        self.assertEqual(seen["body"]["to"], ["ana@example.com"])
        self.assertIn("no-reply@ravnir.org", seen["body"]["from"])
        self.assertIn("plain", seen["body"]["text"])
        self.assertIn("html", seen["body"]["html"])

    def test_errors_never_contain_the_key(self):
        for exc in (urllib.error.HTTPError("u", 403, "forbidden", {}, None), urllib.error.URLError("down")):
            with mock.patch("urllib.request.urlopen", side_effect=exc):
                with self.assertRaises(MailError) as cm:
                    ResendMailer(KEY).send(msg())
            self.assertNotIn(KEY, str(cm.exception))

    def test_key_must_look_like_a_resend_key(self):
        with self.assertRaises(ValueError):
            ResendMailer("sk_live_nope")

    def test_config_needs_an_owner_only_key_file(self):
        import os, tempfile
        d = tempfile.mkdtemp()
        f = os.path.join(d, "resend.key")
        open(f, "w").write(KEY)
        os.chmod(f, 0o644)
        env = {"ARGUS_PORTAL_MAIL": "resend", "ARGUS_PORTAL_RESEND_KEY_FILE": f}
        from argus_portal import config
        with self.assertRaises(PortalConfigError):
            config.read_secret_file(f, "Resend key file")
        os.chmod(f, 0o600)
        self.assertEqual(config.read_secret_file(f, "Resend key file").decode(), KEY)
        del env


class TemplateTests(unittest.TestCase):
    URL = "https://portal.ravnir.org/verify?token=abc123"

    def test_every_template_has_text_html_link_and_no_remote_content(self):
        for m in (EM.verify(self.URL, "Ana Silva"), EM.reset(self.URL), EM.exists("https://p/login", "https://p/forgot"),
                  EM.trial_ready("https://portal.ravnir.org", "TRIAL-1"), EM.welcome("https://portal.ravnir.org", "Ana Silva"),
                  EM.password_changed("https://portal.ravnir.org/login")):
            self.assertTrue(m["subject"] and m["text"] and m["html"])
            self.assertIn("https://", m["text"])
            self.assertNotRegex(m["html"], r"<script|<link|url\(http")
            self.assertEqual(re.findall(r'src="([^"]+)"', m["html"]), ["https://ravnir.org/assets/mark.png"])   # only our own logo
            self.assertEqual(m["html"].count("<html"), 1)
        v = EM.verify(self.URL, "Ana Silva")
        self.assertIn(f'href="{self.URL}"', v["html"])
        self.assertIn(self.URL, v["text"])
        self.assertIn("Hi Ana,", v["text"])

    def test_values_are_escaped(self):
        m = EM.verify('https://x/?a=1&b="><script>', '<b>Eve</b> x')
        self.assertNotIn("<script>", m["html"])
        self.assertNotIn("<b>Eve</b>", m["html"])
        self.assertIn("&amp;", m["html"])


if __name__ == "__main__":
    unittest.main()
