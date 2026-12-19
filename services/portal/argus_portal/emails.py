"""Transactional email templates: one branded layout, a plain-text twin for every message.

Email clients ignore external CSS and most modern CSS, so the layout is table based with inline styles (the portal's page CSP does not
apply to email). No remote images, no tracking pixels, no scripts: nothing loads when the message is opened. Every value is escaped."""
from __future__ import annotations

from html import escape as e

NAVY, PANEL, LINE, TEXT, MUTED, FLAME = "#050816", "#0d1434", "#1f2a5c", "#eceefa", "#a3aacb", "#ff6b35"


def _button(url: str, label: str) -> str:
    return (f'<table role="presentation" cellpadding="0" cellspacing="0" style="margin:24px 0"><tr><td style="border-radius:10px;'
            f'background:{FLAME};background-image:linear-gradient(90deg,#ffb13b,#ff6b35,#e5265c)">'
            f'<a href="{e(url, quote=True)}" style="display:inline-block;padding:14px 26px;font:700 16px/1 Arial,Helvetica,sans-serif;'
            f'color:#1a0b05;text-decoration:none;border-radius:10px">{e(label)}</a></td></tr></table>')


def layout(preheader: str, heading: str, paragraphs: list[str], *, button: tuple[str, str] | None = None, footer: str = "") -> str:
    body = "".join(f'<p style="margin:0 0 14px;font:16px/1.6 Arial,Helvetica,sans-serif;color:{TEXT}">{p}</p>' for p in paragraphs)
    btn = _button(*button) if button else ""
    link = (f'<p style="margin:0 0 14px;font:13px/1.5 Arial,Helvetica,sans-serif;color:{MUTED}">Button not working? Paste this address into '
            f'your browser:<br><span style="word-break:break-all;color:{TEXT}">{e(button[0])}</span></p>') if button else ""
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="color-scheme" content="dark">
<title>{e(heading)}</title></head>
<body style="margin:0;padding:0;background:{NAVY}">
<div style="display:none;max-height:0;overflow:hidden;opacity:0">{e(preheader)}</div>
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:{NAVY}"><tr><td align="center" style="padding:32px 12px">
<table role="presentation" width="560" cellpadding="0" cellspacing="0" style="width:100%;max-width:560px">
<tr><td style="padding:0 4px 20px;font:800 22px Arial,Helvetica,sans-serif;color:#fff">Ravnir</td></tr>
<tr><td style="background:{PANEL};border:1px solid {LINE};border-radius:16px;padding:32px 28px">
<h1 style="margin:0 0 18px;font:800 26px/1.2 Arial,Helvetica,sans-serif;color:#fff">{e(heading)}</h1>
{body}{btn}{link}
</td></tr>
<tr><td style="padding:18px 4px 0;font:12px/1.6 Arial,Helvetica,sans-serif;color:{MUTED}">{footer or "You are receiving this because of activity on your Ravnir account."}<br>Ravnir &middot; digital forensics and incident response</td></tr>
</table></td></tr></table></body></html>"""


def _msg(subject: str, preheader: str, heading: str, lines: list[str], button: tuple[str, str] | None, footer: str = "") -> dict:
    text = "\n\n".join([heading, *lines] + ([f"{button[1]}:\n{button[0]}"] if button else []) + ([footer] if footer else []))
    return {"subject": subject, "text": text,
            "html": layout(preheader, heading, [e(x) for x in lines], button=button, footer=e(footer))}


def verify(url: str, name: str = "") -> dict:
    hi = f"Hi {name.split()[0]}," if name.strip() else "Welcome,"
    return _msg("Activate your Ravnir account", "One click and your account is ready.", "Activate your Ravnir account",
                [hi, "Your account is created. Confirm your email address to activate it and open your portal, your downloads and your "
                 "14-day trial licence.", "The link works once and expires in 24 hours."],
                (url, "Activate my account"), "If you did not create this account, ignore this email and nothing happens.")


def reset(url: str) -> dict:
    return _msg("Reset your Ravnir password", "Choose a new password.", "Choose a new password",
                ["We received a request to reset the password of your Ravnir account.", "The link works once and expires in 1 hour. "
                 "Changing the password signs you out everywhere."], (url, "Choose a new password"),
                "If you did not ask for this, ignore this email. Your password stays as it is.")


def exists(login_url: str, forgot_url: str) -> dict:
    return _msg("You already have a Ravnir account", "Sign in or reset your password.", "You already have an account",
                ["Someone (probably you) tried to create a Ravnir account with this address, which already has one.",
                 f"Sign in: {login_url}", f"Forgot your password? {forgot_url}"], (login_url, "Sign in"),
                "If this was not you, you can ignore this email.")


def trial_ready(portal_url: str, license_id: str) -> dict:
    return _msg("Your Ravnir trial licence is ready", "Download your 14-day trial licence.", "Your trial licence is ready",
                [f"Your 14-day trial licence {license_id} is ready in your portal.",
                 "Load it in the app under Licence. Activation works offline: nothing is sent back to us."],
                (portal_url + "/portal", "Open my portal"))
