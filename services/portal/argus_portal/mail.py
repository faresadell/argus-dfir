"""Outgoing email. Two transports:

- OutboxMailer writes each message as an .eml file into a directory (development, tests, and a manual fallback);
- SmtpMailer sends through any SMTP provider (Postmark, Amazon SES, Mailgun, Google Workspace...) over TLS;
- ResendMailer sends through Resend's HTTPS API (https://api.resend.com/emails) with an API key kept in an owner-only file.

Links in messages carry single-use tokens; the token is never logged."""
from __future__ import annotations

import json
import logging
import os
import smtplib
import ssl
import time
import urllib.error
import urllib.request
from email.message import EmailMessage
from email.utils import formataddr, make_msgid

log = logging.getLogger("argus.portal.mail")


def build_message(*, sender: str, sender_name: str, to: str, subject: str, text: str, html: str) -> EmailMessage:
    m = EmailMessage()
    m["From"] = formataddr((sender_name, sender))
    m["To"] = to
    m["Subject"] = subject
    m["Message-ID"] = make_msgid(domain=sender.rsplit("@", 1)[-1])
    m.set_content(text)
    m.add_alternative(html, subtype="html")
    return m


class OutboxMailer:
    def __init__(self, directory: str) -> None:
        os.makedirs(directory, mode=0o700, exist_ok=True)
        self.directory = directory

    def send(self, msg: EmailMessage) -> None:
        name = f"{time.time_ns()}.eml"
        fd = os.open(os.path.join(self.directory, name), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(bytes(msg))
        log.info("mail to %s written to the outbox (%s)", msg["To"], msg["Subject"])


class SmtpMailer:
    def __init__(self, host: str, port: int, username: str, password: str, *, implicit_tls: bool = False, timeout: float = 20) -> None:
        self.host, self.port, self.username, self.password = host, port, username, password
        self.implicit_tls, self.timeout = implicit_tls, timeout

    def send(self, msg: EmailMessage) -> None:
        ctx = ssl.create_default_context()
        if self.implicit_tls:
            s = smtplib.SMTP_SSL(self.host, self.port, timeout=self.timeout, context=ctx)
        else:
            s = smtplib.SMTP(self.host, self.port, timeout=self.timeout)
            s.starttls(context=ctx)                 # never sends credentials or mail over a plain connection
        try:
            if self.username:
                s.login(self.username, self.password)
            s.send_message(msg)
        finally:
            try:
                s.quit()
            except smtplib.SMTPException:
                pass
        log.info("mail to %s sent (%s)", msg["To"], msg["Subject"])


class MailError(Exception):
    pass


class ResendMailer:
    """Resend HTTPS API. The key goes only in the Authorization header; it is never logged and never part of an error message."""
    URL = "https://api.resend.com/emails"

    def __init__(self, api_key: str, *, timeout: float = 20, url: str = URL) -> None:
        if not api_key.startswith("re_"):
            raise ValueError("a Resend API key starts with re_")
        self._key, self.timeout, self.url = api_key, timeout, url

    def send(self, msg: EmailMessage) -> None:
        text = msg.get_body(("plain",))
        html = msg.get_body(("html",))
        payload = {"from": msg["From"], "to": [msg["To"]], "subject": msg["Subject"],
                   "text": text.get_content() if text else "", "html": html.get_content() if html else ""}
        req = urllib.request.Request(self.url, data=json.dumps(payload).encode(), method="POST",
                                     headers={"Authorization": f"Bearer {self._key}", "Content-Type": "application/json",
                                              "User-Agent": "ravnir-portal/1"})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:      # noqa: S310 - fixed https URL
                r.read(65536)
        except urllib.error.HTTPError as ex:
            raise MailError(f"Resend answered HTTP {ex.code}") from None
        except (urllib.error.URLError, OSError) as ex:
            raise MailError(f"Resend could not be reached: {type(ex).__name__}") from None
        log.info("mail to %s sent through Resend (%s)", msg["To"], msg["Subject"])
