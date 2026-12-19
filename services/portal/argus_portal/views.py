"""Server-rendered pages. No JavaScript, no inline styles (the CSP forbids both); every value is escaped."""
from __future__ import annotations

from collections.abc import Iterable
from html import escape as e
from urllib.parse import quote

LOGO = ('<svg class="mark" viewBox="0 0 32 32" aria-hidden="true"><defs><linearGradient id="f" x1="0" y1="0" x2="0" y2="1">'
        '<stop offset="0" stop-color="#FFB13B"/><stop offset=".5" stop-color="#FF6B35"/><stop offset="1" stop-color="#E5265C"/></linearGradient>'
        '</defs><path d="M2 5h7.4L18.6 27H11.2Z" fill="#fff"/><path d="M22.6 5H30l-8.2 19.6-3.7-8.8Z" fill="url(#f)"/></svg>')

COUNTRIES = ["Egypt", "Saudi Arabia", "United Arab Emirates", "Qatar", "Kuwait", "Bahrain", "Oman", "Jordan", "Morocco", "Tunisia",
             "Algeria", "Iraq", "Lebanon", "Turkey", "United States", "Canada", "United Kingdom", "Ireland", "Germany", "France",
             "Netherlands", "Belgium", "Spain", "Italy", "Portugal", "Switzerland", "Austria", "Sweden", "Norway", "Denmark", "Finland",
             "Poland", "Czechia", "Romania", "Greece", "India", "Pakistan", "Singapore", "Malaysia", "Indonesia", "Japan", "South Korea",
             "Australia", "New Zealand", "Brazil", "Mexico", "Argentina", "Chile", "South Africa", "Nigeria", "Kenya", "Other"]


def page(title: str, body: str, *, user: dict | None = None, csrf: str = "", site_url: str = "", wide: bool = False) -> str:
    nav = ""
    if user:
        admin = '<a href="/admin">Admin</a>' if user["role"] == "admin" else ""
        who = e((user.get("name") or user["email"]).strip())
        nav = (f'<nav class="top-nav"><a href="/portal/downloads">Downloads</a>{admin}'
               f'<details class="usermenu"><summary>{who}</summary><div class="menu">'
               f'<a href="/portal">My dashboard</a><a href="/portal/downloads">Free trial and downloads</a>'
               f'<a href="/account">Account and password</a>'
               f'<form method="post" action="/logout">{csrf_field(csrf)}<button class="link" type="submit">Log out</button></form></div></details></nav>')
    else:
        nav = '<nav class="top-nav"><a href="/start">Sign in</a><a class="btn small" href="/signup">Create account</a></nav>'
    home = e(site_url) if site_url else "/"
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="same-origin"><meta name="robots" content="noindex">
<title>{e(title)} | Ravnir</title><link rel="stylesheet" href="/static/portal.css"><link rel="icon" href="/static/mark.svg" type="image/svg+xml">
</head><body>
<header class="bar"><a class="brand" href="{home}">{LOGO}<span>Ravnir</span></a>{nav}</header>
<main class="{'wide' if wide else 'narrow'}">{body}</main>
<footer class="foot">Ravnir customer portal. Questions: <a href="mailto:support@ravnir.org">support@ravnir.org</a></footer>
</body></html>"""


def csrf_field(token: str) -> str:
    return f'<input type="hidden" name="csrf" value="{e(token)}">' if token else ""


def notice(text: str, kind: str = "info") -> str:
    role = "alert" if kind == "error" else "status"
    icon = {"ok": '<path d="M20 6 9 17l-5-5"/>', "error": '<path d="M12 8v5m0 3.5v.5"/><circle cx="12" cy="12" r="9"/>'}.get(
        kind, '<circle cx="12" cy="12" r="9"/><path d="M12 11v5m0-8.5v.5"/>')
    return (f'<p class="notice {kind}" role="{role}"><span class="n-ic" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" '
            f'stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">{icon}</svg></span>'
            f'<span class="n-tx">{e(text)}</span></p>')


def field(name: str, label: str, *, type_: str = "text", value: str = "", auto: str = "", required: bool = True, hint: str = "",
          extra: str = "") -> str:
    req = " required" if required else ""
    ac = f' autocomplete="{auto}"' if auto else ""
    h = f'<small id="{name}-hint">{e(hint)}</small>' if hint else ""
    desc = f' aria-describedby="{name}-hint"' if hint else ""
    return (f'<label class="field" for="{name}"><span>{e(label)}</span>'
            f'<input id="{name}" name="{name}" type="{type_}" value="{e(value)}"{ac}{req}{desc}{extra}>{h}</label>')


def country_select(selected: str = "") -> str:
    opts = "".join(f'<option{" selected" if c == selected else ""}>{e(c)}</option>' for c in COUNTRIES)
    return (f'<label class="field" for="country"><span>Country</span><select id="country" name="country" required>'
            f'<option value="">Choose…</option>{opts}</select></label>')


def signup(form: dict, error: str = "", terms_url: str = "", privacy_url: str = "") -> str:
    err = notice(error, "error") if error else ""
    terms = f'<a href="{e(terms_url)}">Terms</a>' if terms_url else "Terms"
    privacy = f'<a href="{e(privacy_url)}">Privacy notice</a>' if privacy_url else "Privacy notice"
    return f"""<section class="split">
<div class="pitch"><p class="kicker">14-day free trial</p><h1>Create your Ravnir account</h1>
<p>One account gives you the installers, your trial licence and, later, your purchased licences. No credit card.</p>
<ol class="steps"><li><b>Create your account</b><span>Work email and a password.</span></li>
<li><b>Activate it</b><span>We email you a link. It works once and expires in 24 hours.</span></li>
<li><b>Download and start</b><span>Install Ravnir, load your trial licence and open your first case.</span></li></ol></div>
<form class="card" method="post" action="/signup" novalidate>{err}
{field("name", "Full name", value=form.get("name", ""), auto="name")}
{field("email", "Work email", type_="email", value=form.get("email", ""), auto="email")}
{field("company", "Company or organisation", value=form.get("company", ""), auto="organization")}
{country_select(form.get("country", ""))}
{field("password", "Password", type_="password", auto="new-password", hint="At least 12 characters. A passphrase is easiest.")}
{field("password2", "Repeat password", type_="password", auto="new-password")}
<label class="check"><input type="checkbox" name="terms" value="1" required> <span>I accept the {terms} and have read the {privacy}.</span></label>
<label class="check"><input type="checkbox" name="marketing" value="1"{" checked" if form.get("marketing") else ""}> <span>Email me product news (at most monthly). Optional.</span></label>
<button class="btn" type="submit">Create account</button>
<p class="alt">Already have an account? <a href="/login">Sign in</a></p></form></section>"""


def check_email(email: str) -> str:
    return f"""<section class="card center"><div class="big-icon" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="5" width="18" height="14" rx="2"/><path d="m3.5 6.5 8.5 7 8.5-7"/></svg></div><h1>Check your email</h1>
<p>If <b>{e(email)}</b> can receive mail, an activation link is on its way. Open it on this device to activate your account.</p>
<p class="muted">Nothing after a few minutes? Check spam, or <a href="/resend">send the link again</a>.</p></section>"""


def start(email: str = "", error: str = "", nxt: str = "") -> str:
    """Step 1 of sign-in: the email only. The answer never depends on whether the address has an account (no enumeration)."""
    hidden = f'<input type="hidden" name="next" value="{e(nxt)}">' if nxt else ""
    return f"""<form class="card start" method="post" action="/start" novalidate><h1>Sign in to Ravnir</h1>
<p class="lede">Enter your work email. You will sign in, or create your account, in the next step.</p>
{notice(error, "error") if error else ""}{hidden}{field("email", "Work email", type_="email", value=email, auto="email")}
<button class="btn" type="submit">Continue</button>
<p class="alt">14-day free trial. No credit card.</p></form>"""


def login(error: str = "", info: str = "", email: str = "", otp: bool = False, csrf: str = "", nxt: str = "", locked: bool = False) -> str:
    msg = (notice(error, "error") if error else "") + (notice(info, "ok") if info else "")
    otp_field = field("otp", "Authenticator code", auto="one-time-code", extra=' inputmode="numeric" maxlength="6"',
                      hint="Admins: the 6-digit code from your authenticator app.") if otp else ""
    if locked:
        who = (f'<p class="pwho"><b>{e(email)}</b> <a href="/start">Not you?</a></p><input type="hidden" name="email" value="{e(email)}">')
        title, intro = "Enter your password", "If you have a Ravnir account, enter its password. New here? Create your account below; it takes a minute."
        newhere = (f'<p class="newhere"><b>New to Ravnir?</b> <a class="btn line small" href="/signup?email={quote(email, safe="@")}">'
                   "Create your account</a></p>")
    else:
        who = field("email", "Email", type_="email", value=email, auto="email")
        title, intro, newhere = "Sign in", "", '<p class="alt">New here? <a href="/signup">Create an account</a></p>'
    return f"""<form class="card" method="post" action="/login" novalidate>{csrf_field(csrf)}{f'<input type="hidden" name="next" value="{e(nxt)}">' if nxt else ""}<h1>{title}</h1>{f"<p class='lede'>{intro}</p>" if intro else ""}{msg}
{who}
{field("password", "Password", type_="password", auto="current-password")}{otp_field}
<button class="btn" type="submit">Sign in</button>
<p class="alt"><a href="/forgot">Forgot your password?</a></p>{newhere}</form>"""


def simple_email_form(title: str, action: str, intro: str, button: str, info: str = "") -> str:
    return f"""<form class="card" method="post" action="{action}" novalidate><h1>{e(title)}</h1><p>{e(intro)}</p>
{notice(info, "ok") if info else ""}{field("email", "Email", type_="email", auto="email")}
<button class="btn" type="submit">{e(button)}</button><p class="alt"><a href="/login">Back to sign in</a></p></form>"""


def reset_form(token: str, error: str = "") -> str:
    return f"""<form class="card" method="post" action="/reset" novalidate><h1>Choose a new password</h1>
{notice(error, "error") if error else ""}<input type="hidden" name="token" value="{e(token)}">
{field("password", "New password", type_="password", auto="new-password", hint="At least 12 characters.")}
{field("password2", "Repeat password", type_="password", auto="new-password")}
<button class="btn" type="submit">Save password</button></form>"""


def link_invalid(what: str) -> str:
    return f"""<section class="card center"><h1>This link does not work</h1>
<p>The {e(what)} link is used, expired or replaced by a newer one.</p>
<p><a class="btn" href="{'/resend' if what == 'activation' else '/forgot'}">Send a new link</a></p></section>"""


def _date(iso: str | None) -> str:
    return e(iso[:16].replace("T", " ") + " UTC") if iso else "—"


_IC = {
    "down": '<path d="M12 3v12m0 0-4-4m4 4 4-4M5 21h14"/>',
    "tag": '<path d="M3 12V3h9l9 9-9 9-9-9Z"/><circle cx="7.5" cy="7.5" r="1.2"/>',
    "help": '<circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="3.5"/><path d="m5.6 5.6 3.9 3.9m5 5 3.9 3.9m0-12.8-3.9 3.9m-5 5-3.9 3.9"/>',
    "star": '<path d="m12 3 2.7 5.6 6.1.9-4.4 4.3 1 6.1L12 17l-5.4 2.9 1-6.1L3.2 9.5l6.1-.9L12 3Z"/>',
    "key": '<circle cx="8" cy="15" r="4"/><path d="m11 12 9-9m-3 3 3 3"/>',
    "user": '<circle cx="12" cy="8" r="4"/><path d="M4 21c0-4 3.6-7 8-7s8 3 8 7"/>',
    "gift": '<path d="M4 11h16v10H4zM3 7h18v4H3zM12 7v14M12 7c-2 0-4-1-4-3s3-2 4 3c1-5 4-5 4-3s-2 3-4 3Z"/>',
    "one": '<circle cx="12" cy="8" r="4"/><path d="M5 21c0-4 3-6 7-6s7 2 7 6"/>',
    "two": '<path d="M12 3 4 7v6c0 4 3 7 8 8 5-1 8-4 8-8V7l-8-4Z"/><path d="m9 12 2 2 4-4"/>',
    "team": '<circle cx="9" cy="8" r="3.5"/><circle cx="17" cy="9" r="2.5"/><path d="M2 20c0-3.5 3-6 7-6s7 2.500 7 6M17 14c3 0 5 2 5 5"/>',
    "org": '<path d="M4 21V5l8-2v18M12 9l8 2v10M8 9h1m-1 4h1m-1 4h1m8-2h1m-1 4h1"/>',
    "arrow": '<path d="M5 12h14m-5-5 5 5-5 5"/>',
}


def ic(name: str, cls: str = "ic") -> str:
    return (f'<svg class="{cls}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" '
            f'stroke-linejoin="round" aria-hidden="true">{_IC[name]}</svg>')


def _initials(name: str, email: str) -> str:
    parts = [w for w in (name or "").split() if w]
    if len(parts) >= 2:
        return (parts[0][0] + parts[-1][0]).upper()
    return ((parts[0][:2] if parts else email[:2])).upper()


# the same wording as the website's pricing page (site/site.json and scripts/build_site.py), so a customer reads one offer
PLAN_CARDS = [
    ("individual", "Individual", "One examiner on a workstation or a small server",
     ["1 examiner, unlimited cases", "Evidence intake, chain of custody and signed export",
      "Windows event logs with Sigma, disk images, executables and documents", "Signed reports", "Incident response playbooks", "Threat hunting"]),
    ("professional", "Professional", "One examiner who also needs endpoint collection, cloud logs and the API",
     ["Everything in Individual", "Governed endpoint collection", "Cloud, SaaS and identity logs (limited verification)", "API access",
      "Your branding on reports"]),
    ("team", "Team", "A DFIR team sharing cases, up to 10 examiners",
     ["Everything in Professional", "Shared casework with per-case membership", "Up to 10 examiners, priced per examiner"]),
]
OFFER_PCT = 40


PLAN_ICON = {"individual": "one", "professional": "two", "team": "team"}


def _money(v: float) -> str:
    return f"${v:,.0f}" if float(v).is_integer() else f"${v:,.2f}"


def offer_price(list_price: int) -> float:
    return round(list_price * (100 - OFFER_PCT) / 100, 2)


def _plan_cards(csrf: str, has_trial: bool, trial_live: dict | None, ck_ready: bool, offer_text: str, contact_url: str, current: str) -> str:
    if trial_live:
        trial_btn = f'<p class="muted">Active until <b>{_date(trial_live["not_after"])}</b>.</p>'
    elif has_trial:
        trial_btn = '<p class="muted">Your trial has ended. Choose a plan to keep working.</p>'
    else:
        trial_btn = (f'<form method="post" action="/portal/trial">{csrf_field(csrf)}'
                     '<button class="btn" type="submit">Start my 14-day trial</button></form>')
    cards = [f'<li class="card plan"><span class="pico">{ic("gift")}</span><h3>Free trial</h3><p class="pwho">Try everything first, on your own evidence</p>'
             '<p class="price"><b>Free</b> <span>for 14 days, no credit card</span></p>' + trial_btn +
             '<ul class="ticks"><li>Every feature of every plan</li><li>Up to 3 examiners and 10 cases</li>'
             '<li>Then read-only: your cases stay readable and exportable</li></ul></li>']
    for pid, name, who, bullets in PLAN_CARDS:
        price = LIST_PRICE[pid]
        unit = "per examiner per month" if pid == "team" else "per month"
        li = "".join(f"<li>{e(b)}</li>" for b in bullets)
        if offer_text:
            shown = (f'<p class="price"><s>${price["annual"]}</s> <b>{_money(offer_price(price["annual"]))}</b> <span>{unit}, billed yearly</span></p>'
                     f'<p class="muted">Monthly: <s>${price["monthly"]}</s> {_money(offer_price(price["monthly"]))} {unit}. '
                     f'Launch price for your first year; then ${price["annual"]} yearly or ${price["monthly"]} monthly.</p>')
        else:
            shown = (f'<p class="price"><b>${price["annual"]}</b> <span>{unit}, billed yearly</span></p>'
                     f'<p class="muted">${price["monthly"]} {unit} if billed monthly.</p>')
        if current == pid:
            act = '<p class="tag ok">Your current plan</p>'
        elif ck_ready:
            act = (f'<a class="btn" href="/portal/buy?plan={pid}&amp;cycle=annual">Subscribe yearly</a>'
                   f'<a class="btn line" href="/portal/buy?plan={pid}&amp;cycle=monthly">Subscribe monthly</a>')
        else:
            act = f'<a class="btn line" href="{e(contact_url or "/portal")}">Ask us for a licence</a>'
        badge = '<span class="pop">Most popular</span>' if pid == "professional" else ""
        cards.append(f'<li class="card plan{" current" if current == pid else ""}{" featured" if pid == "professional" else ""}">{badge}'
                     f'<span class="pico">{ic(PLAN_ICON[pid])}</span><h3>{e(name)}</h3><p class="pwho">{e(who)}</p>'
                     f'{shown}{act}<ul class="ticks">{li}</ul></li>')
    cards.append(f'<li class="card plan"><span class="pico">{ic("org")}</span><h3>Enterprise</h3><p class="pwho">Larger teams, with seats and terms as licensed</p>'
                 '<p class="price"><b>Custom</b> <span>seats and terms as licensed</span></p>'
                 f'<a class="btn line" href="{e(contact_url or "/portal")}">Contact sales</a>'
                 '<ul class="ticks"><li>Everything in Team</li><li>Examiners as licensed</li><li>Single sign-on with OpenID Connect (preview)</li>'
                 '<li>Terms agreed with you</li></ul></li>')
    note = (f'<div class="offer" role="status"><span class="offer-pct">{OFFER_PCT}%</span><span><b>Launch offer</b>'
            f'<span>{e(offer_text)}</span></span></div>') if offer_text else ""
    return f'{note}<ul class="plans">{"".join(cards)}</ul>'


PLATFORMS = ("Windows", "macOS", "Linux")


def _platform_of(f: dict) -> str:
    v = (f.get("platform") or "").lower()
    return next((x for x in PLATFORMS if x.lower() in v), "Other")


def downloads_page(files: list, has_licence: bool, csrf: str = "", licence_html: str = "") -> str:
    """Splunk-style: the licence first, then one tab per operating system with every package, its size and SHA-256.
    The tabs are plain radio inputs and CSS, so they work under the strict CSP with no script."""
    groups: dict[str, list] = {}
    for f in files:
        groups.setdefault(_platform_of(f), []).append(f)
    tabs, panels = [], []
    plats = list(PLATFORMS) + (["Other"] if "Other" in groups else [])
    first_open = next((x for x in plats if x in groups), plats[0])     # open the tab that has a package
    for plat in plats:
        key = plat.lower()
        tabs.append(f'<input type="radio" name="os" id="os-{key}" class="os-in"{" checked" if plat == first_open else ""}>'
                    f'<label for="os-{key}" class="os-tab">{e(plat)}</label>')
        items = groups.get(plat, [])
        if items:
            rows = "".join(
                f'<li class="pkg"><div class="pkg-name"><b>{e(x["name"])}</b><span class="muted">{e(x["platform"] or plat)}</span><code title="SHA-256">{e(x["sha256"])}</code></div>'
                f'<a class="btn small" href="/portal/download/{e(x["name"])}">{ic("down")} Download now</a></li>' for x in items)
        else:
            rows = (f'<li class="pkg empty"><div class="pkg-name"><b>Ravnir for {e(plat)}</b><span class="muted">Not published yet.</span></div><span class="tag">Coming soon</span></li>')
        panels.append(f'<ul class="pkgs os-{key}">{rows}</ul>')
    if has_licence:
        lic = licence_html
    else:
        lic = ('<section class="card lic"><h2>' + ic("key") + ' Your licence</h2><p>You need a licence file to activate the app. '
               'Start your 14-day free trial now, or choose a plan.</p><div class="row">'
               f'<form method="post" action="/portal/trial">{csrf_field(csrf)}<button class="btn" type="submit">Start my 14-day trial</button></form>'
               '<a class="btn line" href="/portal#plans">See plans</a></div></section>')
    first = files[0]["name"] if files else "<file>"
    return f"""<section class="hero-band"><p class="kicker">Get started</p><h1>Choose your download</h1>
<p class="lede">Ravnir runs on your own server or workstation. Your evidence stays there.</p></section>
{lic}
<section class="card dl"><h2>Choose your installation package</h2>{"" if files else '<p class="muted">The first public build is being prepared. We email you the day it is ready to download.</p>'}<div class="os">{"".join(tabs)}{"".join(panels)}</div>
<p class="links"><a href="{"/portal/downloads#verify"}">Check the SHA-256</a> <a href="mailto:support@ravnir.org">Ask support</a></p></section>
<section class="card" id="verify"><h2>Check the file you downloaded</h2><p>Every package lists its SHA-256. Compare it with the file you received
before you install:</p><pre class="cmd">sha256sum {e(first)}</pre><p class="muted">On Windows: <code>Get-FileHash &lt;file&gt; -Algorithm SHA256</code>.
On macOS: <code>shasum -a 256 &lt;file&gt;</code>. The two values must be identical.</p></section>
<p class="alt"><a href="/portal">Back to my portal</a></p>"""


def licence_card(trials: list, paid: list, now_iso: str) -> str:
    """The licence the account holds now (paid first, then trial), with its download button; empty when there is none."""
    active = [t for t in trials if t["not_after"] > now_iso]
    live = [x for x in paid if x["not_after"] > now_iso]
    if live:
        x = live[0]
        status = (f'<section class="card status"><h2>Your subscription</h2><p><b>{e(x["plan"]).capitalize()}</b>, licence <code>{e(x["license_id"])}</code>, '
                  f'valid until <b>{_date(x["not_after"])}</b>.</p><p class="muted">Each renewal brings a new licence file here and by email. '
                  'Receipts come from Paddle, who process the payment. To change or cancel, write to support@ravnir.org.</p>'
                  f'<a class="btn" href="/portal/licence/{e(x["license_id"])}">Download licence file</a></section>')
    elif active:
        t = active[0]
        status = (f'<section class="card status"><h2>Your trial</h2><p>Licence <code>{e(t["license_id"])}</code> is valid until '
                  f'<b>{_date(t["not_after"])}</b>.</p><a class="btn" href="/portal/licence/{e(t["license_id"])}">Download licence file</a></section>')
    else:
        status = ""
    return status


def portal(user: dict, csrf: str, trials: list, downloads: Iterable[dict], files: list, now_iso: str, msg: str = "",
           contact_url: str = "", paid: list | None = None, ck_ready: bool = False, offer_text: str = "") -> str:
    active = [t for t in trials if t["not_after"] > now_iso]
    live = [x for x in (paid or []) if x["not_after"] > now_iso]
    status = licence_card(trials, paid or [], now_iso)
    current = live[0]["plan"] if live else ""
    plans = _plan_cards(csrf, bool(trials), active[0] if active else None, ck_ready, offer_text if not live else "", contact_url, current)
    if files:
        dl = f'{len(files)} file{"s" if len(files) != 1 else ""} for {e(", ".join(sorted({f["platform"] for f in files if f["platform"]})))}.'
    else:
        dl = "The first public build is being prepared. We email you the day it is ready."
    name = user["name"].split()[0] if user["name"] else ""
    badge = ("Subscriber" if live else "Free trial active" if active else "No plan yet")
    tile = lambda href, img, title, text, icon: (
        f'<a class="dtile" href="{href}"><img class="t3d" src="/static/3d/{img}.jpg" alt="" width="320" height="320" loading="lazy">'
        f'<span class="dt-body"><span class="dt-ico">{ic(icon)}</span><b>{title}</b><span>{text}</span></span><span class="dt-go">{ic("arrow")}</span></a>')
    tiles = "".join([
        tile("/portal/downloads", "server", "Free trial and downloads", "Your trial licence and the installers for Windows, macOS and Linux, each with its SHA-256.", "down"),
        tile("#plans", "vault", "Plans and subscription", "Compare plans. The launch offer is applied at checkout.", "tag"),
        tile("mailto:support@ravnir.org", "shield", "Support", "Write to support@ravnir.org. We answer on working days.", "help"),
        tile("/portal/review", "chain", "Write a review", "Used Ravnir? We publish your review after we check it.", "star"),
    ])
    return f"""{notice(msg, "ok") if msg else ""}
<section class="welcome"><span class="avatar" aria-hidden="true">{e(_initials(user["name"], user["email"]))}</span>
<div><h1>Welcome, {e(name)}</h1><p class="lede">{e(user["email"])} <span class="tag{' ok' if (live or active) else ''}">{badge}</span></p></div></section>
{status}
<div class="dtiles">{tiles}</div>
<div class="grid2"><section class="card"><h2>{ic("user")} Profile details</h2><dl class="dl"><dt>Username</dt><dd>{e(user["email"])}</dd>
<dt>Name</dt><dd>{e(user["name"])}</dd><dt>Company</dt><dd>{e(user["company"])}</dd><dt>Country</dt><dd>{e(user["country"])}</dd></dl>
<a class="btn line small" href="/account">Edit account and password</a></section>
<section class="card"><h2>{ic("key")} Get started</h2><ol class="track"><li><b>Choose a plan</b><span>Start the free trial or subscribe.</span></li>
<li><b>Download Ravnir</b><span>{dl}</span></li><li><b>Activate in the app</b><span>Open Ravnir, sign in as administrator, go to Licence and load your licence file. Activation works offline.</span></li></ol></section></div>
<h2 class="sec" id="plans">Choose your plan</h2>{plans}"""


def account_page(user: dict, csrf: str, error: str = "", info: str = "") -> str:
    return f"""<h1>Account</h1><div class="grid2"><section class="card"><h2>Your details</h2><dl class="dl">
<dt>Name</dt><dd>{e(user["name"])}</dd><dt>Email</dt><dd>{e(user["email"])}</dd><dt>Company</dt><dd>{e(user["company"])}</dd>
<dt>Country</dt><dd>{e(user["country"])}</dd><dt>Member since</dt><dd>{_date(user["created_at"])}</dd></dl></section>
<form class="card" method="post" action="/account/password" novalidate>{csrf_field(csrf)}<h2>Change password</h2>
{notice(error, "error") if error else ""}{notice(info, "ok") if info else ""}
{field("current", "Current password", type_="password", auto="current-password")}
{field("password", "New password", type_="password", auto="new-password", hint="At least 12 characters. Signs out your other sessions.")}
{field("password2", "Repeat new password", type_="password", auto="new-password")}
<button class="btn" type="submit">Change password</button></form></div>"""


# ---- admin -----------------------------------------------------------------------------------------------------------------------------
def admin_nav(active: str) -> str:
    items = [("/admin", "Overview"), ("/admin/accounts", "Customers"), ("/admin/trials", "Trials"), ("/admin/reviews", "Reviews"),
             ("/admin/audit", "Audit log")]
    return '<nav class="tabs">' + "".join(f'<a href="{h}"{" aria-current=page" if h == active else ""}>{t}</a>' for h, t in items) + "</nav>"


def admin_overview(fig: dict, recent: list) -> str:
    tiles = [("Customer accounts", fig["accounts"]), ("Activated", fig["verified"]), ("Sign-ups, last 7 days", fig["signups_7d"]),
             ("Trials issued", fig["trials"]), ("Trials active now", fig["trials_active"]), ("Downloads, last 7 days", fig["downloads_7d"]),
             ("Reviews waiting for approval", fig.get("reviews_pending", 0))]
    t = "".join(f'<div class="tile"><b>{v}</b><span>{e(k)}</span></div>' for k, v in tiles)
    return f"""<h1>Admin</h1>{admin_nav("/admin")}<div class="tiles">{t}</div>
<h2>Newest customers</h2>{accounts_table(recent)}"""


def accounts_table(rows: list) -> str:
    if not rows:
        return '<p class="muted">No accounts yet.</p>'
    def state(a):
        if a["disabled_at"]:
            return '<span class="tag bad">Disabled</span>'
        return '<span class="tag ok">Active</span>' if a["verified_at"] else '<span class="tag warn">Not activated</span>'
    body = "".join(f'<tr><td><a href="/admin/accounts/{e(a["id"])}">{e(a["name"])}</a><small>{e(a["email"])}</small></td>'
                   f'<td>{e(a["company"])}</td><td>{e(a["country"])}</td><td>{state(a)}</td><td>{_date(a["created_at"])}</td>'
                   f'<td>{_date(a["last_login_at"])}</td></tr>' for a in rows)
    return ('<div class="table-wrap"><table><thead><tr><th>Customer</th><th>Company</th><th>Country</th><th>Status</th><th>Created</th>'
            f'<th>Last sign-in</th></tr></thead><tbody>{body}</tbody></table></div>')


def admin_accounts(rows: list, q: str) -> str:
    return f"""<h1>Customers</h1>{admin_nav("/admin/accounts")}<form class="search" method="get" action="/admin/accounts">
<input name="q" value="{e(q)}" placeholder="Search name, email or company" aria-label="Search customers"><button class="btn line" type="submit">Search</button></form>
{accounts_table(rows)}"""


def admin_account(a: dict, trials: list, downloads: list, audit: list, csrf: str, msg: str = "") -> str:
    acts = []
    if not a["verified_at"] and not a["disabled_at"]:
        acts.append(("resend", "Resend activation email", "line"))
    if a["role"] == "customer":
        acts.append(("enable", "Enable account", "line") if a["disabled_at"] else ("disable", "Disable account", "danger"))
    forms = "".join(f'<form method="post" action="/admin/accounts/{e(a["id"])}/{act}">{csrf_field(csrf)}'
                    f'<button class="btn {cls}" type="submit">{e(label)}</button></form>' for act, label, cls in acts)
    tr = "".join(f'<tr><td><code>{e(t["license_id"])}</code></td><td>{_date(t["issued_at"])}</td><td>{_date(t["not_after"])}</td>'
                 f'<td>{e(t["issued_by"])}</td><td>{e(t["reason"])}</td></tr>' for t in trials) or '<tr><td colspan="5">None</td></tr>'
    dl = "".join(f'<li>{e(d["file"])} <small>{_date(d["at"])}</small></li>' for d in downloads[:20]) or "<li>None</li>"
    au = "".join(f'<li><small>{_date(x["at"])}</small> {e(x["action"])} <span class="muted">{e(x["detail"])}</span></li>' for x in audit[:30])
    grant = "" if a["disabled_at"] or not a["verified_at"] else f"""<form class="inline" method="post" action="/admin/accounts/{e(a["id"])}/trial">
{csrf_field(csrf)}<input name="reason" required maxlength="200" placeholder="Reason (recorded)" aria-label="Reason for a new trial">
<button class="btn" type="submit">Issue a new 14-day trial</button></form>"""
    return f"""{notice(msg, "ok") if msg else ""}<p><a href="/admin/accounts">← Customers</a></p><h1>{e(a["name"])}</h1>
<p class="lede">{e(a["email"])} · {e(a["company"])} · {e(a["country"])}</p><div class="actions">{forms}</div>
<div class="grid2"><section class="card"><h2>Account</h2><dl class="dl"><dt>Id</dt><dd><code>{e(a["id"])}</code></dd>
<dt>Role</dt><dd>{e(a["role"])}</dd><dt>Created</dt><dd>{_date(a["created_at"])}</dd><dt>Activated</dt><dd>{_date(a["verified_at"])}</dd>
<dt>Disabled</dt><dd>{_date(a["disabled_at"])}</dd><dt>Last sign-in</dt><dd>{_date(a["last_login_at"])}</dd>
<dt>Product news</dt><dd>{"yes" if a["marketing"] else "no"}</dd></dl></section>
<section class="card"><h2>Downloads</h2><ul class="plain">{dl}</ul></section></div>
<section class="card"><h2>Trial licences</h2><div class="table-wrap"><table><thead><tr><th>Licence</th><th>Issued</th><th>Valid until</th>
<th>By</th><th>Reason</th></tr></thead><tbody>{tr}</tbody></table></div>{grant}</section>
<section class="card"><h2>History</h2><ul class="plain">{au or "<li>None</li>"}</ul></section>"""


def admin_trials(rows: list, names: dict, now_iso: str) -> str:
    active, ended = '<span class="tag ok">Active</span>', '<span class="tag">Ended</span>'
    body = "".join(f'<tr><td><code>{e(t["license_id"])}</code></td><td><a href="/admin/accounts/{e(t["account_id"])}">'
                   f'{e(names.get(t["account_id"], t["account_id"]))}</a></td><td>{_date(t["issued_at"])}</td><td>{_date(t["not_after"])}</td>'
                   f'<td>{active if t["not_after"] > now_iso else ended}</td><td>{e(t["issued_by"])}</td></tr>' for t in rows)
    table = (f'<div class="table-wrap"><table><thead><tr><th>Licence</th><th>Customer</th><th>Issued</th><th>Valid until</th><th>State</th>'
             f'<th>By</th></tr></thead><tbody>{body}</tbody></table></div>') if rows else '<p class="muted">No trials yet.</p>'
    return f'<h1>Trials</h1>{admin_nav("/admin/trials")}{table}'


def admin_audit(rows: list) -> str:
    body = "".join(f'<tr><td>{x["seq"]}</td><td>{_date(x["at"])}</td><td>{e(x["actor"])}</td><td>{e(x["action"])}</td>'
                   f'<td>{e(x["target"])}</td><td>{e(x["detail"])}</td><td>{e(x["ip"])}</td></tr>' for x in rows)
    return (f'<h1>Audit log</h1>{admin_nav("/admin/audit")}<p class="muted">Append-only: the database refuses changes and deletions.</p>'
            f'<div class="table-wrap"><table><thead><tr><th>#</th><th>When</th><th>Actor</th><th>Action</th><th>Target</th><th>Detail</th>'
            f'<th>IP</th></tr></thead><tbody>{body}</tbody></table></div>')


# ---- reviews -----------------------------------------------------------------------------------------------------------------------------
STATUS_TEXT = {"pending": "Waiting for approval", "approved": "Published", "rejected": "Not published"}


def review_form(user: dict, csrf: str, mine: dict | None, form: dict | None = None, error: str = "", info: str = "") -> str:
    f = form or mine or {"name": user["name"], "org": user["company"], "role": "", "stars": 5, "text": ""}
    state = f'<p class="muted">Your review: <b>{e(STATUS_TEXT[mine["status"]])}</b>.</p>' if mine else ""
    stars = "".join(f'<label class="star"><input type="radio" name="stars" value="{n}"{" checked" if int(f.get("stars") or 5) == n else ""} required>'
                    f'<span>{n} {"star" if n == 1 else "stars"}</span></label>' for n in range(5, 0, -1))
    return f"""<h1>Write a review</h1>{notice(error, "error") if error else ""}{notice(info, "ok") if info else ""}{state}
<form class="card" method="post" action="/portal/review" novalidate>{csrf_field(csrf)}
<p>Tell other examiners what Ravnir did for you. We publish reviews on our website after checking them; we never change your words.</p>
{field("name", "Name to show", value=f.get("name", ""), auto="name")}
{field("role", "Your role (optional)", value=f.get("role", ""), required=False, hint="For example: DFIR analyst")}
{field("org", "Organisation (optional)", value=f.get("org", ""), auto="organization", required=False)}
<fieldset class="field stars"><legend>Your rating</legend>{stars}</fieldset>
<label class="field" for="text"><span>Your review</span><textarea id="text" name="text" rows="6" maxlength="600" required>{e(f.get("text", ""))}</textarea>
<small>20 to 600 characters. Please do not include case details or evidence.</small></label>
<label class="check"><input type="checkbox" name="consent" value="1" required> I wrote this review myself, it describes my own use of Ravnir, and Ravnir
may publish it on its website with the name, role and organisation above.</label>
<button class="btn" type="submit">{"Update my review" if mine else "Send my review"}</button></form>"""


def admin_reviews(rows: list, csrf: str, msg: str = "") -> str:
    def actions(r):
        out = ""
        for act, label in (("approve", "Publish"), ("reject", "Do not publish")):
            if (act == "approve" and r["status"] != "approved") or (act == "reject" and r["status"] != "rejected"):
                out += (f'<form method="post" action="/admin/reviews/{e(r["id"])}/{act}">{csrf_field(csrf)}'
                        f'<button class="btn small{" ghost" if act == "reject" else ""}" type="submit">{label}</button></form>')
        return out
    body = "".join(f'<tr><td>{e(r["name"])}<br><small class="muted">{e(" · ".join(x for x in (r["role"], r["org"]) if x))}</small></td>'
                   f'<td>{"★" * int(r["stars"])}</td><td>{e(r["text"])}</td><td>{e(STATUS_TEXT[r["status"]])}<br><small class="muted">{_date(r["created_at"])}</small></td>'
                   f'<td class="acts">{actions(r)}</td></tr>' for r in rows)
    table = (f'<div class="table-wrap"><table><thead><tr><th>Reviewer</th><th>Rating</th><th>Review</th><th>State</th><th></th></tr></thead>'
             f'<tbody>{body}</tbody></table></div>') if rows else '<p class="muted">No reviews yet.</p>'
    return (f'<h1>Reviews</h1>{admin_nav("/admin/reviews")}{notice(msg, "ok") if msg else ""}<p class="muted">Published reviews are served at '
            f'<code>/reviews.json</code>; <code>scripts/pull_reviews.py</code> copies them into the website.</p>{table}')


# ---- subscribe (Paddle checkout) -----------------------------------------------------------------------------------------------------
PLAN_NAMES = {"individual": "Individual", "professional": "Professional", "team": "Team"}
LIST_PRICE = {"individual": {"monthly": 60, "annual": 50}, "professional": {"monthly": 120, "annual": 100}, "team": {"monthly": 110, "annual": 90}}


def buy_unavailable(contact_url: str) -> str:
    return (f'<h1>Online purchase is not open yet</h1><p class="lede">Subscriptions are being set up. '
            f'<a href="{e(contact_url or "/portal")}">Contact us</a> and we will send you a licence.</p>'
            '<p><a class="btn" href="/portal">Back to my portal</a></p>')


def buy_choose() -> str:
    return ('<h1>Choose a plan</h1><p class="lede">Pick a plan on our website, or here:</p><ul class="plain">'
            + "".join(f'<li>{e(n)}: <a href="/portal/buy?plan={k}&amp;cycle=annual">annual</a> · '
                      f'<a href="/portal/buy?plan={k}&amp;cycle=monthly">monthly</a></li>' for k, n in PLAN_NAMES.items()) + "</ul>")


def buy_page(user: dict, plan: str, cycle: str, price_id: str, discount_id: str | None, ck, base_url: str) -> str:
    """All values reach the script as data attributes (the CSP forbids inline script). Nothing here is secret."""
    per = "per examiner " if plan == "team" else ""
    qty = (f'<label class="field" for="qty"><span>Number of examiners (1 to 10)</span>'
           f'<input id="qty" type="number" min="1" max="10" value="1" inputmode="numeric"></label>') if plan == "team" else ""
    attrs = (f'data-env="{e(ck.environment)}" data-token="{e(ck.client_token)}" data-price="{e(price_id)}" '
             f'data-discount="{e(discount_id or "")}" data-account="{e(user["id"])}" data-email="{e(user["email"])}" '
             f'data-company="{e(user["company"])}" data-plan="{e(plan)}" data-cycle="{e(cycle)}" data-success="{e(base_url)}/portal?paid=1"')
    shown = LIST_PRICE[plan][cycle]
    months = 12 if cycle == "annual" else 1
    other = "monthly" if cycle == "annual" else "annual"
    if discount_id:
        now_txt = (f'<s>${shown}</s> <b>{_money(offer_price(shown))}</b>')
        today = (f'<tr><th>Launch offer</th><td>{OFFER_PCT}% off for your first year</td></tr>'
                 f'<tr class="total"><th>You pay {"today" if cycle == "annual" else "each month in the first year"}</th>'
                 f'<td><b>{_money(offer_price(shown) * months)}</b> {per}<span class="muted">plus tax where it applies</span></td></tr>'
                 f'<tr><th>From the second year</th><td>{_money(shown * months)} {per}{"per year" if cycle == "annual" else "per month"}</td></tr>')
    else:
        now_txt = f'<b>${shown}</b>'
        today = (f'<tr class="total"><th>You pay {"today" if cycle == "annual" else "each month"}</th>'
                 f'<td><b>{_money(shown * months)}</b> {per}<span class="muted">plus tax where it applies</span></td></tr>')
    return f"""<section class="hero-band"><p class="kicker">Subscribe</p><h1>Ravnir {e(PLAN_NAMES[plan])}</h1>
<p class="lede">{now_txt} {per}per month, {"billed yearly" if cycle == "annual" else "billed monthly"}.
<a href="/portal/buy?plan={e(plan)}&amp;cycle={other}">Switch to {other} billing</a></p></section>
<div class="grid2 buy">
<section class="card"><h2>Order summary</h2><table class="sum"><tbody>
<tr><th>Plan</th><td>{e(PLAN_NAMES[plan])}</td></tr><tr><th>Billing</th><td>{"Yearly" if cycle == "annual" else "Monthly"}</td></tr>
<tr><th>List price</th><td>${shown} {per}per month</td></tr>{today}
</tbody></table><p class="muted">Renews automatically. Cancel any time by writing to support@ravnir.org; the licence stays valid until the end of the
period you paid for.</p></section>
<div id="checkout" class="card" {attrs}><h2>Payment</h2>
{qty}
<p class="muted">You pay on Paddle's secure page. Paddle is the seller of record and sends your receipt and invoices. Your licence arrives in
this portal and by email after the payment. Nothing about your cases is sent to us or to Paddle.</p>
<button class="btn wide" id="pay" type="button">Continue to payment</button>
<p class="notice info" id="pay-error" role="status" hidden><span class="n-tx">Online payment could not start on this device. Reload the page; if it
happens again, write to <a href="mailto:sales@ravnir.org">sales@ravnir.org</a> and we send you a payment link.</span></p>
<p class="alt"><a href="/portal#plans">Back to plans</a></p>
</div></div>
<script src="https://cdn.paddle.com/paddle/v2/paddle.js"></script>
<script src="/static/checkout.js"></script>"""
