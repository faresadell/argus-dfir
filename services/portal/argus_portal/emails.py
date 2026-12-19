"""Transactional email templates: one branded layout, a plain-text twin for every message.

Email clients ignore external CSS and most modern CSS, so the layout is table based with inline styles (the portal's page CSP does not
apply to email). No remote images, no tracking pixels, no scripts: nothing loads when the message is opened. Every value is escaped."""
from __future__ import annotations

from html import escape as e

# the website's own palette (site/style.css): night #050816, panel #0d1434, line #1f2a5c, flare amber -> flame -> rose
NAVY, PANEL, LINE, TEXT, MUTED, FLAME = "#050816", "#0d1434", "#1f2a5c", "#eceefa", "#a3aacb", "#ff6b35"
LOGO_URL = "https://ravnir.org/assets/mark.png"        # our own static file; if images are blocked the wordmark still reads


def _button(url: str, label: str) -> str:
    return (f'<table role="presentation" cellpadding="0" cellspacing="0" style="margin:26px 0 8px"><tr><td style="border-radius:10px;'
            f'background:{FLAME};background-image:linear-gradient(90deg,#ffb13b,#ff6b35,#e5265c)">'
            f'<a href="{e(url, quote=True)}" style="display:inline-block;padding:15px 30px;font:700 16px/1 Arial,Helvetica,sans-serif;'
            f'color:#1a0b05;text-decoration:none;border-radius:10px">{e(label)}</a></td></tr></table>')


def layout(preheader: str, heading: str, paragraphs: list[str], *, button: tuple[str, str] | None = None, footer: str = "") -> str:
    """Same palette and logo as the website: night background, panel card, flare button. Table layout with inline styles (email clients
    ignore external CSS). The only remote content is the logo, a static file on our own domain; there are no tracking pixels or scripts."""
    body = "".join(f'<p style="margin:0 0 16px;font:16px/1.65 Arial,Helvetica,sans-serif;color:{TEXT}">{p}</p>' for p in paragraphs)
    btn = _button(*button) if button else ""
    link = (f'<p style="margin:18px 0 0;font:13px/1.55 Arial,Helvetica,sans-serif;color:{MUTED}">If the button does not work, copy this '
            f'address into your browser:<br><span style="word-break:break-all;color:{TEXT}">{e(button[0])}</span></p>') if button else ""
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="color-scheme" content="dark">
<title>{e(heading)}</title></head>
<body style="margin:0;padding:0;background:{NAVY}">
<div style="display:none;max-height:0;overflow:hidden;opacity:0">{e(preheader)}</div>
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:{NAVY}"><tr><td align="center" style="padding:30px 12px">
<table role="presentation" width="600" cellpadding="0" cellspacing="0" style="width:100%;max-width:600px">
<tr><td style="padding:0 4px 22px"><table role="presentation" cellpadding="0" cellspacing="0"><tr>
<td style="padding-right:10px"><img src="{LOGO_URL}" width="36" height="36" alt="" style="display:block;border:0"></td>
<td style="font:800 24px Arial,Helvetica,sans-serif;color:#ffffff">Ravnir</td></tr></table></td></tr>
<tr><td style="height:3px;background:#ff6b35;background-image:linear-gradient(90deg,#ffb13b,#ff6b35,#e5265c);border-radius:3px 3px 0 0;font-size:0;line-height:0">&nbsp;</td></tr>
<tr><td style="background:{PANEL};border:1px solid {LINE};border-top:0;border-radius:0 0 16px 16px;padding:34px 30px 30px">
<h1 style="margin:0 0 20px;font:800 27px/1.2 Arial,Helvetica,sans-serif;color:#ffffff">{e(heading)}</h1>
{body}{btn}{link}
</td></tr>
<tr><td style="padding:20px 4px 0;font:12px/1.7 Arial,Helvetica,sans-serif;color:{MUTED}">{footer or "You are receiving this because of activity on your Ravnir account."}<br>Questions? Write to support@ravnir.org<br>Ravnir &middot; digital forensics and incident response</td></tr>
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


def welcome(portal_url: str, name: str = "") -> dict:
    hi = f"Hi {name.split()[0]}," if name.strip() else "Welcome,"
    return _msg("Welcome to Ravnir", "Your account is active. Here is where to start.", "Welcome to Ravnir",
                [hi, "Your account is active. Start with the free 14-day trial: it gives you a signed licence for the app and the "
                 "download page for your system.", "Activation works offline. Nothing is sent back to us, and no payment details are needed for the trial."],
                (portal_url + "/portal", "Open my portal"), "You are receiving this because you activated a Ravnir account.")


def password_changed(login_url: str) -> dict:
    return _msg("Your Ravnir password was changed", "Your password was just changed.", "Your password was changed",
                ["The password of your Ravnir account was just changed, and you were signed out of your other sessions.",
                 "If this was you, nothing else is needed. If it was not, reset your password now and write to support@ravnir.org."],
                (login_url, "Sign in"), "We send this message every time a password changes.")
