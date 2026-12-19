#!/usr/bin/env python3
"""Build the Ravnir marketing website (static HTML and CSS, no JavaScript, one self-hosted typeface, no third-party requests).

Claims are tied to the launch ledger (docs/LAUNCH_PROGRAM.md): every feature claim in site/claims.json names a ledger row, and the
build FAILS if that row does not exist or its status is not V (implemented and verified by tests that ran). The "Current limits" page
is generated from the rows that are not V, so the site cannot say more than the ledger does.

  python3 scripts/build_site.py [--out dist/site]
  python3 scripts/build_site.py --release --release-manifest release.json     # refuses placeholders and unreviewed legal pages

release.json: {"version": "1.0.0", "date": "2027-01-15", "files": [{"platform": "Linux x86-64", "name": "...", "url": "https://...",
               "sha256": "<64 hex>", "size": 123}], "verify": "how to verify the signature (text)"}
Without a release manifest the download page says plainly that there is no public release."""
from __future__ import annotations

import argparse
import datetime
import html
import json
import re
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SITE = ROOT / "site"
LEDGER = ROOT / "docs" / "LAUNCH_PROGRAM.md"
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; media-src 'self'; font-src 'self'; connect-src 'self'; "
       "base-uri 'none'; form-action 'none'")  # frame-ancestors only works as an HTTP header (vercel.json, docs/WEBSITE.md)
NAV = [("investigation.html", "Investigation"), ("response.html", "Response"), ("security.html", "Security"), ("demo.html", "Live demo"),
       ("pricing.html", "Pricing"), ("download.html", "Download")]
LEGAL = {"privacy": "Privacy notice", "terms": "Terms", "eula": "End-User Licence Agreement"}
PLACEHOLDER = re.compile(r"\[[^\]]+\]")
TOKEN = re.compile(r"\{\{(\w+)\}\}")
_SHA = re.compile(r"^[0-9a-f]{64}$")
MAX_GROUPS = 8                                  # style.css has tab selectors for eight capability groups
LOGO = ('<svg viewBox="0 0 32 32" aria-hidden="true"><path d="M2 5h7.4L18.6 27H11.2Z" fill="currentColor"/>'
        '<path d="M22.6 5H30l-8.2 19.6-3.7-8.8Z" fill="url(#rv-flare)"/></svg>')   # the Ravnir mark: a split V, white (ink on light) and the flare
FLARE_DEFS = ('<svg width="0" height="0" class="defs" aria-hidden="true"><defs><linearGradient id="rv-flare" x1="0" y1="0" x2="0" y2="1">'
              '<stop offset="0" stop-color="#FFB13B"/><stop offset=".5" stop-color="#FF6B35"/><stop offset="1" stop-color="#E5265C"/>'
              '</linearGradient><linearGradient id="rv-ico" gradientUnits="userSpaceOnUse" x1="3" y1="3" x2="21" y2="21">'
              '<stop offset="0" stop-color="#FFC15A"/><stop offset=".55" stop-color="#FF6B35"/><stop offset="1" stop-color="#E5265C"/>'
              '</linearGradient><linearGradient id="rv-fill" gradientUnits="userSpaceOnUse" x1="10" y1="6" x2="54" y2="60">'
              '<stop offset="0" stop-color="#FFC15A"/><stop offset=".5" stop-color="#FF6B35"/><stop offset="1" stop-color="#E5265C"/>'
              '</linearGradient></defs></svg>')   # rv-ico: in user space, so straight horizontal strokes keep their colour

# The entry intro, on every page: shown whenever someone opens the site from outside it (intro.js decides, before first paint).
INTRO_JS = '<script src="{up}intro.js"></script>\n'
INTRO_LAYERS = 14


def intro_markup(product: str) -> str:
    layer = '<svg viewBox="0 0 32 32"><path class="l" d="M2 5h7.4L18.6 27H11.2Z"/><path class="r" d="M22.6 5H30l-8.2 19.6-3.7-8.8Z"/></svg>'
    face = LOGO.replace(' aria-hidden="true"', "")
    letters = "".join(f"<span>{e(ch)}</span>" for ch in product)
    return (f'<div class="intro"><div class="intro-bg" aria-hidden="true"><div class="intro-glow"></div>'
            f'<div class="intro-scene"><div class="intro-mark">{layer * INTRO_LAYERS}{face}</div>'
            f'<div class="intro-word">{letters}</div><p class="intro-tag">Digital forensics and incident response</p></div>'
            f'<div class="intro-sweep"></div></div>'
            f'<button class="intro-skip" type="button">Skip intro</button></div>\n')

PLATFORMS = [("Windows", ("windows", "win")), ("macOS", ("macos", "mac", "darwin")), ("Linux", ("linux",))]

# Line icons (24x24, stroke = currentColor), drawn for this site
ICON = {
    "vault": '<rect x="3" y="4" width="18" height="16" rx="2"/><circle cx="12" cy="12" r="3.2"/><path d="M12 8.8V7M12 17v-1.8M15.2 12H17M7 12h1.8"/>',
    "shield": '<path d="M12 3 4.5 6v5.5c0 4.6 3.2 8.4 7.5 9.5 4.3-1.1 7.5-4.9 7.5-9.5V6z"/><path d="m8.8 12 2.2 2.2 4.4-4.4"/>',
    "chain": '<path d="M10 14a4 4 0 0 0 5.7 0l3-3a4 4 0 0 0-5.7-5.7l-1 1"/><path d="M14 10a4 4 0 0 0-5.7 0l-3 3A4 4 0 0 0 11 18.7l1-1"/>',
    "server": '<rect x="3.5" y="4" width="17" height="6.5" rx="1.5"/><rect x="3.5" y="13.5" width="17" height="6.5" rx="1.5"/><path d="M7 7.2h.01M7 16.7h.01M11 7.2h6M11 16.7h6"/>',
    "users": '<circle cx="9" cy="8.5" r="3.3"/><path d="M3 19.5c.7-3.3 3.1-5 6-5s5.3 1.7 6 5"/><path d="M15.5 5.6a3.2 3.2 0 0 1 0 5.9M17.5 14.7c1.9.6 3.1 2.2 3.5 4.8"/>',
    "restore": '<path d="M4 12a8 8 0 1 0 2.4-5.7"/><path d="M4 4.5v4h4"/><path d="M12 8v4.2l2.8 1.8"/>',
    "arrow": '<path d="M5 12h13M13 6l6 6-6 6"/>',
    "play": '<path d="M8 5.5v13l10.5-6.5z" fill="currentColor"/>',
    "pause": '<path d="M8.5 5.5v13M15.5 5.5v13"/>',
    "check": '<path d="m5 12.5 4.2 4.2L19 7"/>',
    "search": '<circle cx="10.5" cy="10.5" r="6"/><path d="m15 15 5 5"/>',
    "target": '<circle cx="12" cy="12" r="8"/><circle cx="12" cy="12" r="4"/><path d="M12 2v3M12 19v3M2 12h3M19 12h3"/>',
    "laptop": '<rect x="4" y="5" width="16" height="11" rx="1.5"/><path d="M2 19h20"/>',
    "star": '<path d="m12 3.5 2.6 5.4 5.9.8-4.3 4.1 1 5.8L12 16.9l-5.2 2.7 1-5.8-4.3-4.1 5.9-.8z" fill="currentColor" stroke="none"/>',
    "mic": '<rect x="9" y="3" width="6" height="11" rx="3"/><path d="M5.5 11a6.5 6.5 0 0 0 13 0M12 17.5V21"/>',
    "speaker": '<path d="M4 9.5h3.5L12 5.5v13l-4.5-4H4z"/><path d="M15.5 9a4 4 0 0 1 0 6M18 6.5a7.5 7.5 0 0 1 0 11"/>',
    "send": '<path d="M4 12 20 4l-6 16-2.5-6.5z"/><path d="m11.5 13.5 3-3"/>',
    "close": '<path d="M6 6l12 12M18 6 6 18"/>',
    "download": '<path d="M12 4v11M7 10.5l5 5 5-5M4.5 19.5h15"/>',
    "mail": '<rect x="3" y="5" width="18" height="14" rx="2"/><path d="m4 7 8 6 8-6"/>',
    "key": '<circle cx="8" cy="15" r="4"/><path d="m11 12 8.5-8.5M16 7l2.5 2.5M14 9l2 2"/>',
    "doc": '<path d="M6 3h8l4 4v14H6z"/><path d="M14 3v4h4M9 12h6M9 16h6"/>',
    "clock": '<circle cx="12" cy="12" r="8.5"/><path d="M12 7.5V12l3 2"/>',
    "lock": '<rect x="5" y="10.5" width="14" height="10" rx="2"/><path d="M8 10.5V8a4 4 0 0 1 8 0v2.5"/>',
    "eye": '<path d="M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12z"/><circle cx="12" cy="12" r="3"/>',
    "card": '<rect x="3" y="5.5" width="18" height="13" rx="2"/><path d="M3 10h18M7 15h4"/>',
    "building": '<path d="M4 20V5.5L12 3v17M12 8h8v12M7.5 8h1M7.5 12h1M7.5 16h1M15.5 12h1M15.5 16h1M2 20h20"/>',
}

# Capability tab icon and real console screenshot (assets/media), by group position in claims.json
CAP_MEDIA = [("vault", "tour/03-integrity.jpg"), ("shield", "tour/05-detections.jpg"), ("search", "tour/07-timeline.jpg"),
             ("target", "tour/10-incidents.jpg"), ("laptop", ""), ("building", "")]
# Interactive tour: screenshots recorded from a real session (apps/web/e2e/demo.record.mjs)
TOUR = [("01-dashboard.jpg", "Sign in", "Examiners land on a dashboard computed from recorded data, nothing estimated."),
        ("02-evidence.jpg", "Add evidence", "Each item is hashed with SHA-256, SHA-1 and MD5 while it streams in, and stored read-only."),
        ("03-integrity.jpg", "Verify integrity", "Re-hash an item at any time and compare it with the hashes taken on intake."),
        ("04-investigation.jpg", "Run an investigation", "The engine classifies each item and routes it to the right specialist tools."),
        ("05-detections.jpg", "Detections", "Sigma matches with ATT&CK techniques, and tools that did not run are named, never hidden."),
        ("06-findings.jpg", "Findings with a basis", "Every finding names the evidence, record, tool and run that produced it."),
        ("07-timeline.jpg", "Timeline", "A deterministic timeline across evidence items, with undated items kept apart."),
        ("08-report.jpg", "Signed report", "The report carries its own SHA-256 and lists how each result was produced."),
        ("09-hunting.jpg", "Threat hunting", "Run hunts across cases and keep the queries and results with the case."),
        ("10-incidents.jpg", "Incident response", "Playbooks with tasks that need a second person to approve and verify.")]
CAP = {img: (t, d) for img, t, d in TOUR}


def caption(img: str) -> str:
    """Explains what the screen shows, from the same TOUR text the demo page uses, so a caption never says more than the demo does."""
    t, d = CAP[img]
    return f"<figcaption><b>{e(t)}.</b> {e(d)} Synthetic evidence.</figcaption>"


STORIES = [("02-evidence.jpg", "Evidence that stays untouched",
            "Every item is hashed with SHA-256, SHA-1 and MD5 while it streams in, checked against the hash declared at collection and stored "
            "read-only. Re-hash it at any time and compare it with the hashes taken on intake.", "See how a case is protected", "security.html"),
           ("06-findings.jpg", "Findings that show their basis",
            "Sigma matches arrive with their ATT&CK techniques, and every finding names the evidence, record, tool and run that produced it. "
            "Tools that did not run are named, never hidden.", "Explore investigation", "investigation.html"),
           ("10-incidents.jpg", "Hunt and respond inside the case",
            "Run hunts across cases and keep the queries and results with the case. Response playbooks hold tasks that one responder requests "
            "and a second person approves and verifies.", "Explore hunting and response", "response.html"),
           ("08-report.jpg", "Reports that prove their own integrity",
            "Each report carries its own SHA-256 and lists how every result in it was produced. The case leaves as a signed bundle that a "
            "standalone verifier checks without trusting the software.", "Start your free trial", "trial.html")]
TOOLS = ["The Sleuth Kit", "Sigma", "YARA", "capa", "FLOSS", "ExifTool", "qpdf", "MITRE ATT&amp;CK", "Argon2id", "Ed25519"]
PILLARS = [("vault", "Prove every result",
            "Every file is hashed the moment it lands and kept read-only. Each finding links back to the evidence, the tool and the run "
            "that produced it.", "Explore investigation", "investigation.html"),
           ("shield", "Analyse in confinement",
            "Tools run without network access, on copies they cannot write back to. Malware is analysed statically and never executed.",
            "Explore the security model", "security.html"),
           ("chain", "Respond with two people",
            "Response tasks need a second person to approve and verify them, and every action lands in a hash-chained audit log.",
            "Explore hunting and response", "response.html")]


def _investigation_closing(site) -> str:
    return (f'<section class="psec" id="platform" aria-labelledby="flow-h"><h2 id="flow-h">One platform, from intake to signed export</h2>'
            f'<p class="lede">Each step leaves a record you can show to someone who does not trust the software.</p>'
            f'<div class="rings-wrap">{platform_svg()}</div></section>'
            f'<section class="psec" id="capabilities" aria-labelledby="caps-h"><h2 id="caps-h">Everything it does today, verified by tests that ran</h2>'
            f'<p class="lede">Every statement here is tied to a line in our launch ledger. The site build fails if that line is not verified.</p>'
            f'{site.caps_list()}<div class="actions"><a class="btn outline" href="limits.html">See what is still missing</a></div></section>')


def _response_closing(site) -> str:
    pts = "".join(f'<article><span class="pil-ico">{art(ic)}</span><h3>{e(t)}</h3><p>{e(d)}</p></article>' for ic, t, d in [
        ("chain", "Changes leave a trace", "Actions are written to a hash-chained audit log, so a removed or edited entry shows."),
        ("users", "Roles per case", "Deny-by-default roles and per-case membership decide who can see and act on a case."),
        ("doc", "Signed when it leaves", "The case leaves as a signed bundle that a standalone verifier checks without trusting the software.")])
    return (f'<section class="psec" aria-labelledby="ctl-h"><h2 id="ctl-h">Controls built into every response</h2>'
            f'<div class="pil-grid">{pts}</div></section>')


PRODUCTS = {
    "investigation.html": {
        "kicker": "Investigation", "title": "Evidence and investigation", "film": True,
        "lede": "Take evidence in, analyse it in confinement and get findings that show exactly where they came from.",
        "announce": ("New: one timeline across every evidence item in a case", "#pf-h"),
        "intro": ("Results that hold up when someone checks",
                  "From the moment a file arrives to the report you hand over, {p} records the evidence, the tool and the run behind every "
                  "result. Nothing is estimated and nothing is hidden."),
        "sections": [
            ("ev-h", "Evidence that stays untouched",
             "Every item is hashed with SHA-256, SHA-1 and MD5 while it streams in, checked against the hash declared at collection and "
             "stored read-only.", "02-evidence.jpg"),
            ("int-h", "Integrity you can re-check at any time",
             "Re-hash an item whenever you need to and compare it with the hashes taken on intake.", "03-integrity.jpg"),
            ("run-h", "From one upload to a specialist investigation",
             "Choose full triage on upload or set a goal and a task budget. The rule-based Director routes work to specialists. "
             "Review skipped checks separately from failures. The Verifier blocks reports with unsupported findings, and the Advisor "
             "suggests next steps for you to review. Analysis tools run without network access on copies "
             "they cannot write back to. Open Assistant inside the case to search recent results and follow each match to its source.", "04-investigation.jpg")],
        "features_title": "From detections to a signed report",
        "features": [
            ("Detections", "Know what matched and why",
             "Sigma matches arrive with their ATT&CK techniques, and tools that did not run are named, never hidden.", "05-detections.jpg"),
            ("Findings", "Every result shows its basis",
             "Every finding names the evidence, record, tool and run that produced it.", "06-findings.jpg"),
            ("Timeline", "One timeline across the case",
             "A deterministic timeline across evidence items, with undated items kept apart.", "07-timeline.jpg"),
            ("Report", "A report that proves its own integrity",
             "The report carries its own SHA-256 and lists how each result was produced.", "08-report.jpg")],
        "closing": _investigation_closing},
    "response.html": {
        "kicker": "Hunting and response", "title": "Hunting and response", "visual": "10-incidents.jpg",
        "lede": "Hunt across your cases and run response playbooks where one person requests and a second approves and verifies.",
        "announce": ("New: playbooks with two-person approval", "#ir-h"),
        "intro": ("Act fast, never alone",
                  "Hunts and response work stay inside the case, next to the evidence they are based on, so every action can be traced "
                  "back to why it was taken."),
        "sections": [
            ("hunt-h", "Hunts that stay with the case",
             "Run hunts across cases and keep the queries, results and coverage with the case record.", "09-hunting.jpg"),
            ("ir-h", "Playbooks with two-person approval",
             "Response playbooks hold tasks that one responder requests and a second person approves and verifies.", "10-incidents.jpg")],
        "features_title": "Everything a response needs, in one case",
        "features": [
            ("Dashboard", "Start from recorded data",
             "Examiners land on a dashboard computed from recorded data, nothing estimated.", "01-dashboard.jpg"),
            ("Findings", "Act on results with a basis",
             "Every finding names the evidence, record, tool and run that produced it.", "06-findings.jpg"),
            ("Report", "Close the case with proof",
             "The report carries its own SHA-256 and lists how each result was produced.", "08-report.jpg")],
        "closing": _response_closing},
}

FILMS = [("brand", "Every finding, tied to its evidence", "A night on a breach, start to finish.")]   # live-action brand film (AI-generated actors)
HERO_CARDS = [("Live demo", "See a real investigation, start to finish", "#demo"),
              ("Free trial", "Every feature free for 14 days", "trial.html"),
              ("Launch pricing", "Introductory prices for early customers", "pricing.html")]
NEWS = [("Threat hunting", "Hunts that stay with the case", "Run hunts over evidence and keep queries, results and coverage in the case record.",
         "news-hunting.jpg", "investigation.html#capabilities"),
        ("Incident response", "Playbooks with two-person approval", "Response tasks are requested by one responder and approved and verified by another.",
         "ad-incidents.jpg", "investigation.html#capabilities"),
        ("Timeline", "One timeline across every evidence item", "Events from all the evidence in a case on one deterministic timeline, with undated items kept apart.",
         "tour/07-timeline.jpg", "investigation.html#capabilities")]
PLAN_FEATURES = {
    "trial": ["Every feature of every plan", "Up to 3 examiners and 10 cases", "Then read-only: your cases stay readable and exportable"],
    "individual": ["1 examiner, unlimited cases", "Evidence intake, chain of custody and signed export",
                   "Windows event logs with Sigma, disk images, executables and documents", "Signed reports",
                   "Incident response playbooks", "Threat hunting"],
    "professional": ["Everything in Individual", "Governed endpoint collection", "Cloud, SaaS and identity logs (limited verification)",
                     "API access", "Your branding on reports"],
    "team": ["Everything in Professional", "Shared casework with per-case membership", "Up to 10 examiners, priced per examiner"],
    "enterprise": ["Everything in Team", "Examiners as licensed", "Single sign-on with OpenID Connect (preview)", "Terms agreed with you"],
}


# Illustrative icons (64 x 64): one solid shape in the flare gradient behind a white line drawing, offset so the two layers read.
F = 'fill="url(#rv-fill)" stroke="none"'
ART = {
    "shield": f'<path {F} d="M37 12l18 6.5v14c0 11.5-7.5 20-18 25-10.5-5-18-13.5-18-25v-14Z"/>'
              '<path d="M29 6l20 7v17c0 13-8.5 22.5-20 28C17.5 52.5 9 43 9 30V13Z"/><path d="M20 31l6.5 6.5L39 24"/>',
    "vault": f'<circle {F} cx="36" cy="33" r="13"/><rect x="7" y="9" width="46" height="40" rx="5"/><path d="M15 49v6M45 49v6"/>'
             '<circle cx="30" cy="29" r="11"/><path d="M30 20v4M30 34v4M21 29h4M35 29h4"/><circle cx="30" cy="29" r="2.5"/>',
    "chain": f'<rect {F} x="27" y="13" width="30" height="17" rx="8.5" transform="rotate(-35 42 21.5)"/>'
             '<rect x="27" y="13" width="30" height="17" rx="8.5" transform="rotate(-35 42 21.5)"/>'
             '<rect x="7" y="34" width="30" height="17" rx="8.5" transform="rotate(-35 22 42.5)"/><path d="M26 38l12-8"/>',
    "search": f'<circle {F} cx="31" cy="29" r="15"/><circle cx="26" cy="24" r="16"/><path d="M38 36l17 17" stroke-width="5"/>'
              '<path d="M18 22a9 9 0 0 1 8-7"/>',
    "target": f'<circle {F} cx="32" cy="32" r="11"/><circle cx="32" cy="32" r="22"/><circle cx="32" cy="32" r="14"/>'
              '<path d="M32 3v10M32 51v10M3 32h10M51 32h10"/><circle cx="32" cy="32" r="3"/>',
    "laptop": f'<rect {F} x="17" y="17" width="34" height="21" rx="2"/><rect x="11" y="11" width="42" height="31" rx="3"/>'
              '<path d="M4 48h56l-4 7H8Z"/><path d="M27 51h10"/>',
    "building": f'<rect {F} x="35" y="27" width="20" height="29" rx="1"/><path d="M10 56V14l22-8v50M32 20l22 7v29M5 56h54"/>'
                '<path d="M17 20h7M17 29h7M17 38h7M17 47h7M40 36h8M40 45h8"/>',
    "server": f'<rect {F} x="13" y="28" width="44" height="13" rx="3"/><rect x="8" y="7" width="44" height="13" rx="3"/>'
              '<rect x="8" y="25" width="44" height="13" rx="3"/><rect x="8" y="43" width="44" height="13" rx="3"/>'
              '<path d="M15 13.5h14M15 31.5h14M15 49.5h14M44 13.5h.1M44 31.5h.1M44 49.5h.1" stroke-width="3"/>',
    "users": f'<circle {F} cx="40" cy="24" r="9"/><path {F} d="M23 55c0-10 7.5-16 17-16s17 6 17 16Z"/>'
             '<circle cx="23" cy="20" r="8.5"/><path d="M6 51c0-9 7.5-15 17-15 4.5 0 8.5 1.3 11.5 3.6"/><circle cx="40" cy="24" r="9"/>',
    "restore": f'<circle {F} cx="34" cy="34" r="12"/><path d="M53 32a21 21 0 1 1-6.2-14.9"/><path d="M48 7v11H37"/>'
               '<path d="M32 22v10l7 5"/>',
    "download": f'<path {F} d="M9 43h48v9a5 5 0 0 1-5 5H14a5 5 0 0 1-5-5Z"/><path d="M32 6v32M20 26l12 12 12-12"/>'
                '<path d="M6 40v9a5 5 0 0 0 5 5h40a5 5 0 0 0 5-5v-9"/>',
    "mail": f'<path {F} d="M14 20h44v32a3 3 0 0 1-3 3H17a3 3 0 0 1-3-3Z"/><rect x="6" y="13" width="46" height="35" rx="4"/>'
            '<path d="M7 16l22 17 22-17"/>',
    "card": f'<rect {F} x="14" y="22" width="44" height="31" rx="4"/><rect x="6" y="13" width="44" height="31" rx="4"/>'
            '<path d="M6 23h44M13 35h11M29 35h6"/>',
    "clock": f'<path {F} d="M32 32V10a22 22 0 0 1 21 15.5Z"/><circle cx="32" cy="32" r="22"/><path d="M32 18v14l9 6"/>'
             '<path d="M32 6v3M32 55v3M6 32h3M55 32h3"/>',
    "doc": f'<rect {F} x="26" y="24" width="30" height="34" rx="3"/><path d="M14 6h22l12 12v40H14Z"/><path d="M36 6v12h12"/>'
           '<path d="M21 30h20M21 38h20M21 46h12"/>',
    "lock": f'<rect {F} x="16" y="30" width="40" height="27" rx="4"/><rect x="10" y="25" width="40" height="27" rx="4"/>'
            '<path d="M18 25v-7a12 12 0 0 1 24 0v7M30 35v7"/>',
}



R3D = ROOT / "site" / "assets" / "media" / "3d"   # 3D renders (brand colours, no text); used in place of the line art when present


def art(name: str) -> str:
    if (R3D / f"{name}.jpg").is_file():
        return f'<img class="r3d" src="__UP__assets/media/3d/{name}.jpg" alt="" width="320" height="320" loading="lazy">'

    # decorative, so hidden from assistive technology like the line icons
    return (f'<svg class="art" viewBox="0 0 64 64" fill="none" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" '
            f'aria-hidden="true"><g stroke="#fff">{ART[name]}</g></svg>')


def icon(name: str, cls: str = "") -> str:
    c = f' class="{cls}"' if cls else ""
    return (f'<svg{c} viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" '
            f'stroke-linejoin="round" aria-hidden="true">{ICON[name]}</svg>')


# Platform diagram (hero): concentric half rings, evidence at the core. Every label is a verified capability (claims.json / ledger V rows).
RINGS = [  # (outer radius, inner radius, labels from left to right)
    (560, 450, ["Incidents", "Playbooks", "Threat hunts", "Legal hold"]),
    (450, 340, ["Timeline", "Correlation", "ATT&CK coverage", "Signed reports"]),
    (340, 230, ["Sigma", "YARA and capa", "Disk images", "Documents"]),
    (230, 120, ["Confined tool runs", "Audit log"]),
]
RING_NAMES = ["Response and hunting", "Investigation", "Analysis", "Isolation and audit"]


def platform_svg() -> str:
    import math
    cx, cy = 600, 600
    out = ['<svg class="rings" viewBox="0 0 1200 610" role="img" aria-labelledby="rings-t"><title id="rings-t">The Ravnir platform: '
           + "; ".join(f"{n}: {', '.join(r[2])}" for n, r in zip(RING_NAMES, RINGS)) + '; at the core, evidence hashed on intake</title><defs>'
           '<linearGradient id="rv-ring" x1="0" x2="1"><stop offset="0" stop-color="#FFB13B"/><stop offset=".5" stop-color="#FF6B35"/>'
           '<stop offset="1" stop-color="#E5265C"/></linearGradient><radialGradient id="rv-core" cx=".5" cy="1" r="1"><stop offset="0" stop-color="#FF6B35"/>'
           '<stop offset="1" stop-color="#E5265C"/></radialGradient>']
    for i, (ro, ri, labels) in enumerate(RINGS):
        r = (ro + ri) / 2 - 6
        out.append(f'<path id="rp{i}" d="M {cx - r} {cy} A {r} {r} 0 0 1 {cx + r} {cy}"/>')
    out.append("</defs>")
    for i, (ro, ri, labels) in enumerate(RINGS):
        red = i >= 2
        out.append(f'<path class="ring r{i}" pathLength="1" d="M {cx - ro} {cy} A {ro} {ro} 0 0 1 {cx + ro} {cy}" fill="none" '
                   f'stroke="{"url(#rv-ring)" if red else "#2a3566"}" stroke-width="{2.2 if red else 1.4}"/>')
        n = len(labels)
        for k in range(1, n):
            a = math.pi * (1 - k / n)
            x1, y1, x2, y2 = cx + ri * math.cos(a), cy - ri * math.sin(a), cx + ro * math.cos(a), cy - ro * math.sin(a)
            out.append(f'<line class="div d{i}" x1="{x1:.1f}" y1="{y1:.1f}" x2="{x2:.1f}" y2="{y2:.1f}" stroke="#1f2a5c" stroke-width="1.2"/>')
        size = 21 if i < 2 else 19
        for k, lab in enumerate(labels):
            off = (k + .5) / n * 100
            out.append(f'<text class="lab l{i}" font-size="{size}" fill="#f2f2f2" font-weight="600"><textPath href="#rp{i}" startOffset="{off:.2f}%" '
                       f'text-anchor="middle">{e(lab)}</textPath></text>')
    out.append(f'<path class="ring core" pathLength="1" d="M {cx - 120} {cy} A 120 120 0 0 1 {cx + 120} {cy}" fill="url(#rv-core)" stroke="none"/>')
    out.append(f'<text class="lab core-t" x="{cx}" y="{cy - 46}" text-anchor="middle" font-size="27" font-weight="700" fill="#fff">Evidence</text>')
    out.append(f'<text class="lab core-t" x="{cx}" y="{cy - 18}" text-anchor="middle" font-size="15" fill="#fff3e8">hashed on intake</text>')
    out.append("</svg>")
    return "".join(out)


# Internal ledger notes that must never reach the public limits page.
INTERNAL = re.compile(r"\bL\d+[a-z]?\b|\*\*[A-Z]{1,2}\*\*|\b(?:LR|SV)\b|\(decision\)|\bowner\b|\bthis (?:container|host)\b|"
                      r"\bsection \d+\b|\bCI\b|(?:docs|scripts|\.github)/|\b(?=[0-9a-f]*\d)(?=[0-9a-f]*[a-f])[0-9a-f]{7,40}\b")


class SiteError(Exception):
    pass


def e(s) -> str:
    return html.escape(str(s), quote=True)


def parse_ledger(text: str) -> list[dict]:
    """Rows of every table in the ledger: {section, capability, status, gap}."""
    rows, section = [], ""
    for line in text.splitlines():
        if line.startswith("## "):
            section = line[3:].strip()
            continue
        if not line.startswith("| ") or set(line.replace("|", "").strip()) <= {"-", " "}:
            continue
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) < 3 or cells[1] in ("Status",):
            continue
        rows.append({"section": section, "capability": cells[0], "status": cells[1], "gap": cells[-1]})
    return rows


def check_claims(claims: list, rows: list) -> None:
    problems = []
    for group in claims:
        for c in group["items"]:
            hits = [r for r in rows if r["capability"].startswith(c["ledger"])]
            if len(hits) != 1:
                problems.append(f"claim {c['title']!r}: ledger key {c['ledger']!r} matches {len(hits)} rows (need exactly 1)")
            elif not hits[0]["status"].startswith("V"):
                problems.append(f"claim {c['title']!r}: ledger row {hits[0]['capability'][:60]!r} has status {hits[0]['status']!r}, not V")
    if problems:
        raise SiteError("claims not backed by the ledger:\n  " + "\n  ".join(problems))


def _md_inline(s: str) -> str:
    s = e(s)
    s = re.sub(r"`([^`]+)`", r"<code>\1</code>", s)
    return re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", s)


def check_release(cfg: dict, manifest) -> None:
    problems = [f"site.json {k} is still a placeholder: {v}" for k, v in cfg.items() if isinstance(v, str) and PLACEHOLDER.search(v)]
    if not cfg.get("legal_reviewed"):
        problems.append("legal pages have not been reviewed (site.json legal_reviewed is false)")
    for f in sorted((SITE / "legal").glob("*.html")):
        for tok in sorted(set(TOKEN.findall(f.read_text(encoding="utf-8")))):
            if not isinstance(cfg.get(tok), str) or not cfg[tok].strip():
                problems.append(f"site/legal/{f.name} uses {{{{{tok}}}}}, which site.json does not define")
    if manifest is None:
        problems.append("a release build needs --release-manifest")
    else:
        for f in manifest.get("files", []):
            if not str(f.get("url", "")).startswith("https://") or not _SHA.match(str(f.get("sha256", ""))):
                problems.append(f"release file {f.get('name')!r} needs an https URL and a SHA-256")
        if not manifest.get("files"):
            problems.append("release manifest lists no files")
    if problems:
        raise SiteError("not releasable:\n  " + "\n  ".join(problems))


class Site:
    def __init__(self, cfg: dict, claims: list, rows: list, manifest=None, draft=True, public=None, reviews=None) -> None:
        self.cfg, self.claims, self.rows, self.manifest, self.draft = dict(cfg), claims, rows, manifest, draft
        self.offer_ends = self._offer_ends()
        if self.offer_ends and datetime.date.today() > self.offer_ends:
            self.cfg["launch_discount_percent"] = 0        # the offer is over at build time: list prices, no banner (the page also guards itself in the browser)
        self.public = public or {}
        self.review_data = reviews or []

    def _offer_ends(self):
        v = self.cfg.get("launch_offer_ends")
        if not v:
            return None
        try:
            return datetime.date.fromisoformat(v)
        except (TypeError, ValueError):
            raise SiteError("launch_offer_ends must be a date such as 2027-01-18") from None

    def offer_banner(self) -> str:
        """The launch-offer strip on the pricing page. The end date is fixed in site.json: it never restarts, so the countdown is honest.
        site.js counts down from data-ends and, once the day has passed, hides the strip and shows the list prices."""
        d = self.cfg.get("launch_discount_percent") or 0
        if not d:
            return ""
        ends = self.offer_ends
        when = f'Ends <time datetime="{ends.isoformat()}">{ends.day} {ends.strftime("%B %Y")}</time>' if ends else "For a limited time"
        data = f' data-ends="{ends.isoformat()}"' if ends else ""
        return (f'<div class="offer" data-offer{data} role="note"><span class="offer-pct" aria-hidden="true">{d}%</span>'
                f'<div class="offer-text"><b>Launch offer: {d}% off your first year</b>'
                f'<span>{when}<span class="offer-left" data-left></span>. Applies to every paid plan, monthly or annual.</span></div></div>')

    def known(self, key: str) -> str:
        """A site.json value the owner has filled in, or "" while it is still a [placeholder]. Placeholders are never published as
        text or links: a preview build says the detail is published at launch instead (the release build refuses placeholders)."""
        v = self.cfg.get(key) or ""
        return "" if not isinstance(v, str) or PLACEHOLDER.search(v) else v

    def mail_link(self, key: str, subject: str = "") -> str:
        """A mailto link for a filled-in address; otherwise a link to the contact page, which explains."""
        v = self.known(key)
        if not v:
            return ""
        q = f"?subject={subject}" if subject else ""
        return f'<a href="mailto:{e(v)}{q}">{e(v)}</a>'

    def not_verified(self) -> list[dict]:
        return [r for r in self.rows if not r["status"].startswith("V")]

    # ---- chrome -------------------------------------------------------------------------------------------------------
    def page(self, path: str, title: str, body: str, intro: bool = False) -> str:
        up = "../" * path.count("/")
        cur = lambda href: ' aria-current="page"' if href == path else ""
        links = "".join(f'<a href="{up}{href}"{cur(href)}>{e(label)}</a>' for href, label in NAV)
        p, c = self.cfg["product"], self.cfg
        offer = self.offer()
        legal = "".join(f'<li><a href="{up}legal/{k}.html">{e(v)}</a></li>' for k, v in LEGAL.items())
        signin = f'<a class="signin" href="{e(self.portal())}/start">Sign in</a>' if self.portal() else ""
        return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="{CSP}">
<meta name="referrer" content="same-origin">
<meta name="color-scheme" content="dark light">
<meta name="theme-color" content="#050816">
<title>{e(title)} | {e(p)}</title>
<meta name="description" content="{e(c['tagline'])}">
<link rel="preload" href="{up}assets/archivo.woff2" as="font" type="font/woff2" crossorigin>
<link rel="stylesheet" href="{up}style.css">
<link rel="icon" href="{up}assets/mark.svg" type="image/svg+xml">
{INTRO_JS.format(up=up) if intro else ""}<script src="{up}ask-kb.js" defer></script>
<script src="{up}site.js" defer></script>
</head>
<body>
{FLARE_DEFS}
{intro_markup(p) if intro else ""}<a class="skip" href="#main">Skip to content</a>
<header class="site"><div class="wrap">
<a class="brand" href="{up}index.html" aria-label="{e(p)} home">{LOGO}<span>{e(p)}</span></a>
<nav class="main" aria-label="Main">{links}</nav>
<div class="hdr-actions">{signin}<a class="btn line small" href="{up}contact.html">Contact sales</a><a class="btn flare small" href="{up}trial.html">Start free trial</a></div>
<details class="menu"><summary aria-label="Menu"><span></span><span></span><span></span></summary><nav aria-label="Main (compact)">{links}{signin}<a href="{up}contact.html">Contact sales</a><a class="btn flare" href="{up}trial.html">Start free trial</a></nav></details>
</div></header>
<main id="main">
{"" if path == "index.html" else self.subnav(title, body)}{body.replace("__UP__", up)}
</main>
{self.lightbox().replace("__UP__", up) if 'data-film="' in body else ""}{self.ask_markup()}
<footer><div class="wrap">
<div class="fgrid">
<div class="fbrand"><a class="brand" href="{up}index.html">{LOGO}<span>{e(p)}</span></a><p>{e(c['tagline'])}</p>
<a class="btn flare small" href="{up}trial.html">Start your 14-day free trial</a></div>
<div><h2>Product</h2><ul><li><a href="{up}investigation.html">Evidence and investigation</a></li><li><a href="{up}response.html">Hunting and response</a></li><li><a href="{up}security.html">Security</a></li><li><a href="{up}demo.html">Live demo</a></li><li><a href="{up}index.html#films">Videos</a></li>
<li><a href="{up}investigation.html#capabilities">Capabilities</a></li><li><a href="{up}limits.html">Current limits</a></li></ul></div>
<div><h2>Get started</h2><ul><li><a href="{up}trial.html">Free trial</a></li><li><a href="{up}pricing.html">Pricing</a></li>
<li><a href="{up}download.html">Download</a></li><li><a href="{up}contact.html">Contact sales</a></li><li><a href="{f"mailto:{e(self.known('support_email'))}" if self.known('support_email') else f"{up}contact.html"}">Support</a></li></ul></div>
<div><h2>Legal</h2><ul>{legal}<li><a href="{up}legal/licenses.html">Third-party licences</a></li></ul></div>
</div>
<div class="fine"><p>&copy; {e(c['product'])}. Everything here is backed by tests that ran; the rest is on the
<a href="{up}limits.html">current limits</a> page.</p><p>{self.privacy_line()}</p></div>
</div></footer>
</body>
</html>
"""

    def privacy_line(self) -> str:
        if self.cfg.get("ask_remote"):
            return "No cookies and no tracking. The assistant sends your question to our AI service to answer it; nothing else is sent."
        return "No cookies, no tracking and no third-party requests. The site assistant answers without sending your questions anywhere."

    def ask_markup(self) -> str:
        """The floating 'Ask Ravnir' button and its chat panel. site.js runs it; without JavaScript the button stays hidden."""
        p = e(self.cfg["product"])
        mark = LOGO
        note = ("Answers come from this website's facts, written by our AI service. Do not type case details or "
                "personal data. Voice input uses your browser's speech service." if self.cfg.get("ask_remote") else
                "Answers come only from this website. Your questions are not sent to us. Voice input uses your browser's speech service.")
        return (f'<button class="ask-btn" type="button" aria-expanded="false" aria-controls="ask" hidden><span class="mk">{mark}</span>'
                f'<span class="t">Ask {p}</span></button>\n'
                f'<section class="ask" id="ask" role="dialog" aria-label="Ask {p}" hidden><div class="ask-top">{mark}<span><b>Ask {p}</b>'
                f'<small>Answers from this site, in English or Arabic</small></span>'
                f'<button class="lng" type="button" aria-label="العربية">ع</button>'
                f'<button class="spk" type="button" aria-pressed="false" aria-label="Read answers aloud">{icon("speaker")}</button>'
                f'<button class="x" type="button" aria-label="Close">{icon("close")}</button></div>'
                f'<div class="ask-log" aria-live="polite"></div><div class="ask-sugg"></div>'
                f'<form class="ask-in"><input type="text" name="q" autocomplete="off" maxlength="300" aria-label="Your question" placeholder="Ask in English or Arabic">'
                f'<button class="mic" type="button" aria-pressed="false" aria-label="Ask by voice" hidden>{icon("mic")}</button>'
                f'<button class="send" type="submit" aria-label="Send">{icon("send")}</button></form>'
                f'<p class="ask-note">{note}</p></section>\n')

    def portal(self) -> str:
        """The customer portal's https base URL (site.json `portal_url`), or "" while there is none: then the trial page falls back to
        asking for a licence by email."""
        u = (self.cfg.get("portal_url") or "").rstrip("/")
        if u and not re.match(r"^https://[A-Za-z0-9.-]+(:[0-9]{1,5})?$", u):
            raise SiteError("portal_url must be an https origin such as https://portal.example.com")
        return u

    # ---- pricing data -------------------------------------------------------------------------------------------------
    def offer(self) -> str:
        d = self.cfg.get("launch_discount_percent") or 0
        if not d:
            return ""
        return f"{d}% off your first year on every plan, and every plan starts with a {self.cfg.get('trial_days', 14)}-day free trial."

    def prices(self) -> list[dict]:
        """Validated plan prices: per examiner per month, list and launch price, monthly and annual billing."""
        d = self.cfg.get("launch_discount_percent") or 0
        if not isinstance(d, int) or not 0 <= d <= 90:
            raise SiteError("launch_discount_percent must be an integer from 0 to 90")
        out = []
        for x in self.cfg["plans"]:
            pr = x.get("price")
            if pr is None:
                out.append({**x, "custom": True})
                continue
            for k in ("monthly", "annual"):
                if not isinstance(pr.get(k), (int, float)) or pr[k] <= 0:
                    raise SiteError(f"plan {x['id']}: price.{k} must be a positive number")
            if pr["annual"] > pr["monthly"]:
                raise SiteError(f"plan {x['id']}: the annual price per month must not exceed the monthly price")
            out.append({**x, "custom": False, "list": pr, "now": {k: round(v * (100 - d) / 100) for k, v in pr.items()}})
        return out

    # ---- Ask Ravnir: the site assistant's answers ------------------------------------------------------------------------
    def ask_facts(self) -> dict:
        """Facts for the server-side assistant (api/ask.py): the same verified text as the pages, as plain text."""
        kb = self.ask_kb()
        names = {"I": "limited verification", "P": "partial", "M": "not built yet", "B": "blocked", "D": "deferred"}
        lines = [x["en"] for x in kb["entries"] if x["link"]]
        lines += [f"Capability ({g['group']}): {c['title']}: {c['text']}" for g in self.claims for c in g["items"]]
        lines += [f"Plan {k}: " + "; ".join(v) for k, v in PLAN_FEATURES.items()]
        lines += [f"Current limit ({names[code]}): {re.sub(r'[`*]', '', cap)}" for code, cap, _gap in self.public_rows()]
        return {"product": self.cfg["product"], "facts": "\n".join(lines)}

    def ask_kb(self) -> dict:
        """Answers for the on-site assistant, built from the same verified text as the pages (no network, no model). Each entry has
        keywords in English and Arabic, an answer in both languages and a link to the page that says more."""
        p, days = self.cfg["product"], self.cfg.get("trial_days", 14)
        d = self.cfg.get("launch_discount_percent") or 0
        plans_en, plans_ar = [], []
        for x in self.prices():
            if x["custom"]:
                plans_en.append(f"{x['name']}: custom, seats and terms as licensed")
                plans_ar.append(f"{x['name']}: سعر حسب الاتفاق، والمقاعد والشروط حسب الترخيص")
            else:
                u_en = x.get("unit", "per month")
                u_ar = "لكل فاحص شهريًا" if "examiner" in u_en else "شهريًا"
                plans_en.append(f"{x['name']}: ${x['now']['annual']} {u_en} billed annually (${x['now']['monthly']} billed monthly)")
                plans_ar.append(f"{x['name']}: {x['now']['annual']}$ {u_ar} بالدفع السنوي ({x['now']['monthly']}$ بالدفع الشهري)")
        off_en = f" Launch prices are {d}% off the list price for your first year." if d else ""
        off_ar = f" أسعار الإطلاق أقل من السعر الأساسي بنسبة {d}% في السنة الأولى." if d else ""
        dl_en = (f"Version {self.manifest['version']} is on the download page, with the SHA-256 of every file." if self.manifest
                 else "There is no public release yet. Evaluation builds are provided on request.")
        dl_ar = (f"الإصدار {self.manifest['version']} موجود في صفحة التحميل مع بصمة SHA-256 لكل ملف." if self.manifest
                 else "لا يوجد إصدار عام حتى الآن. نوفر نسخ تقييم عند الطلب.")
        mail = self.known("contact_email")
        ct_en = f"Write to {mail}." if mail else "Our sales and support addresses are published with the first release; the contact page explains how to reach us."
        ct_ar = f"راسلنا على {mail}." if mail else "عناوين المبيعات والدعم تُنشر مع أول إصدار، وصفحة التواصل توضح طريقة الوصول إلينا."
        n = len(self.public_rows())
        E = [
            (["what is", "ravnir", "product", "platform", "dfir", "ايه هو", "ما هو", "رافنير", "البرنامج", "المنتج", "بيعمل", "يعمل", "منصة"],
             f"{p} is a self-hosted digital forensics and incident response platform. It hashes evidence as it arrives, runs analysis tools in confinement, and shows the evidence, tool and run behind every result.",
             f"{p} منصة للتحقيق الجنائي الرقمي والاستجابة للحوادث تعمل على أجهزتك أنت. تحسب بصمة الأدلة لحظة وصولها، وتشغّل أدوات التحليل داخل عزل، وتعرض الدليل والأداة والتشغيل وراء كل نتيجة.",
             "investigation.html#platform"),
            (["price", "pricing", "cost", "plan", "plans", "how much", "pay", "سعر", "اسعار", "أسعار", "بكام", "كام", "تكلفة", "خطة", "خطط", "باقة", "باقات", "اشتراك"],
             "Plans, per examiner:\n" + "\n".join(plans_en) + "." + off_en + f" Every plan starts with a {days}-day free trial.",
             "الخطط لكل فاحص:\n" + "\n".join(plans_ar) + "." + off_ar + f" كل خطة تبدأ بتجربة مجانية لمدة {days} يومًا.",
             "pricing.html"),
            (["trial", "free", "try", "test", "demo licence", "تجربة", "مجاني", "مجانا", "مجانًا", "جرب", "اجرب", "تجريبي"],
             f"The free trial lasts {days} days, includes every feature, allows up to 3 examiners and 10 cases, and needs no credit card. When it ends the installation becomes read-only: your cases stay readable and exportable and nothing is deleted.",
             f"التجربة المجانية مدتها {days} يومًا، وفيها كل المزايا، وحتى 3 فاحصين و10 قضايا، ولا تحتاج بطاقة ائتمان. بعد انتهائها يصبح التثبيت للقراءة فقط: قضاياك تظل قابلة للقراءة والتصدير ولا يُحذف شيء.",
             "trial.html"),
            (["buy", "purchase", "invoice", "checkout", "licence", "license", "اشتري", "شراء", "فاتورة", "ادفع", "دفع", "رخصة", "ترخيص"],
             "Prices are in US dollars per examiner, excluding tax. Online checkout is not open yet: choose Buy on the pricing page and we send you an invoice and a signed licence. Licences are verified offline.",
             "الأسعار بالدولار الأمريكي لكل فاحص ولا تشمل الضرائب. الدفع الإلكتروني غير متاح بعد: اختر شراء من صفحة الأسعار ونرسل لك فاتورة وترخيصًا موقّعًا. يتم التحقق من الترخيص بدون إنترنت.",
             "pricing.html"),
            (["install", "download", "windows", "mac", "macos", "linux", "docker", "server", "workstation", "setup", "تثبيت", "تنزيل", "تحميل", "ويندوز", "ماك", "لينكس", "سيرفر", "خادم", "دوكر"],
             f"{p} runs on a Linux server with Docker, or as a workstation on Windows, macOS or Linux. Tool confinement needs a Linux host. {dl_en}",
             f"{p} يعمل على خادم لينكس باستخدام Docker، أو كمحطة عمل على ويندوز أو ماك أو لينكس. عزل الأدوات يحتاج جهاز لينكس. {dl_ar}",
             "download.html"),
            (["privacy", "private", "cloud", "data", "leave", "send", "sent", "sent to", "evidence sent", "leaves", "offline", "بتتبعت", "تتبعت", "يتبعت", "بتطلع", "تخرج", "خصوصية", "بيانات", "سحابة", "كلاود", "بيتبعت", "ترسل", "اوفلاين", "بدون انترنت", "فين"],
             f"Your evidence stays with you. {p} runs on infrastructure you control, evidence is never sent to us, licences are checked offline, and support bundles contain no evidence.",
             f"أدلتك تبقى عندك. {p} يعمل على أجهزة تتحكم فيها أنت، ولا تُرسل الأدلة إلينا أبدًا، والترخيص يُتحقق منه بدون إنترنت، وحزم الدعم لا تحتوي على أي دليل.",
             "security.html"),
            (["hash", "hashes", "integrity", "sha", "md5", "chain of custody", "custody", "court", "evidence", "بصمة", "هاش", "سلامة", "سلسلة الحيازة", "محكمة", "دليل", "ادلة", "أدلة"],
             "Every item is hashed with SHA-256, SHA-1 and MD5 while it streams in, checked against the hash declared at collection and stored read-only. You can re-hash it at any time, every action goes to a hash-chained audit log, and the case leaves as a signed bundle that a standalone verifier checks.",
             "كل دليل تُحسب له بصمات SHA-256 وSHA-1 وMD5 أثناء رفعه، ويُقارن بالبصمة المعلنة عند الجمع، ويُخزن للقراءة فقط. تقدر تعيد حساب البصمة في أي وقت، وكل إجراء يُسجل في سجل تدقيق متسلسل، والقضية تُصدَّر كحزمة موقّعة يتحقق منها برنامج تحقق مستقل.",
             "security.html"),
            (["tools", "analysis", "sleuth", "tsk", "yara", "capa", "floss", "exiftool", "qpdf", "disk", "image", "executable", "malware", "document", "ادوات", "أدوات", "تحليل", "صورة قرص", "ديسك", "ملفات تنفيذية", "مالوير", "برمجيات خبيثة", "مستندات"],
             "Analysis covers Windows event logs with Sigma, disk images with The Sleuth Kit, executables with YARA, capa and FLOSS (analysed statically, never executed) and documents with ExifTool and qpdf. Tools run without network access, on copies they cannot write back to.",
             "التحليل يشمل سجلات أحداث ويندوز مع Sigma، وصور الأقراص مع The Sleuth Kit، والملفات التنفيذية مع YARA وcapa وFLOSS (تحليل ثابت بدون تشغيلها أبدًا)، والمستندات مع ExifTool وqpdf. الأدوات تعمل بدون إنترنت وعلى نسخ لا تستطيع الكتابة عليها.",
             "investigation.html#capabilities"),
            (["sigma", "event log", "evtx", "att&ck", "attack", "mitre", "detection", "detections", "سيجما", "سجلات", "اكتشاف", "كشف", "ميتر"],
             "Sigma evaluation was validated on 37,364 real Windows event records. Matches arrive with their ATT&CK techniques, every finding names the evidence, record, tool and run that produced it, and tools that did not run are named, never hidden.",
             "تقييم قواعد Sigma تم التحقق منه على 37,364 سجل أحداث ويندوز حقيقي. كل تطابق يظهر مع تقنيات ATT&CK، وكل نتيجة تذكر الدليل والسجل والأداة والتشغيل الذي أنتجها، والأدوات التي لم تعمل تُذكر ولا تُخفى.",
             "investigation.html#capabilities"),
            (["report", "reports", "export", "signed", "تقرير", "تقارير", "تصدير", "موقع", "موقّع"],
             "Each report carries its own SHA-256 and lists how every result in it was produced. The case leaves as a signed bundle that a standalone verifier checks without trusting the software.",
             "كل تقرير يحمل بصمة SHA-256 الخاصة به ويوضح كيف نتجت كل نتيجة فيه. والقضية تُصدَّر كحزمة موقّعة يتحقق منها برنامج تحقق مستقل دون الحاجة للثقة في البرنامج نفسه.",
             "investigation.html#capabilities"),
            (["incident", "response", "playbook", "hunt", "hunting", "approval", "legal hold", "حادث", "حوادث", "استجابة", "صيد", "تهديدات", "موافقة", "تجميد"],
             "Incident response uses playbooks whose tasks one responder requests and a second person approves and verifies. Threat hunts run across cases and keep their queries and results with the case. Legal hold and disposal are built in.",
             "الاستجابة للحوادث تعتمد على خطط عمل، كل مهمة فيها يطلبها مستجيب ويوافق عليها ويتحقق منها شخص ثانٍ. وصيد التهديدات يعمل عبر القضايا ويحفظ الاستعلامات والنتائج مع القضية. والتجميد القانوني والإتلاف الآمن مدمجان.",
             "investigation.html#capabilities"),
            (["security", "secure", "password", "2fa", "two-factor", "mfa", "roles", "argon", "sso", "audit", "امان", "أمان", "حماية", "باسورد", "كلمة المرور", "صلاحيات", "تحقق بخطوتين"],
             "Passwords are hashed with Argon2id, authenticator codes are supported, roles deny by default and administrators are kept apart from examiners. Actions are written to a hash-chained audit log. Single sign-on with OpenID Connect is in preview on Enterprise.",
             "كلمات المرور تُحفظ بـ Argon2id، ورموز تطبيقات التحقق مدعومة، والصلاحيات ممنوعة افتراضيًا، والمسؤولون منفصلون عن الفاحصين. وكل إجراء يُسجل في سجل تدقيق متسلسل. والدخول الموحد عبر OpenID Connect متاح كنسخة تجريبية في خطة Enterprise.",
             "security.html"),
            (["endpoint", "endpoints", "collection", "cloud logs", "saas", "identity", "api", "اجهزة", "أجهزة طرفية", "جمع", "سجلات السحابة", "واجهة برمجية"],
             "The Professional plan adds governed endpoint collection (enrolled endpoints, reviewed and signed collection jobs), cloud, SaaS and identity logs with limited verification, and API access.",
             "خطة Professional تضيف جمع الأدلة من الأجهزة الطرفية بشكل محكوم (أجهزة مسجلة ومهام جمع مراجَعة وموقّعة)، وسجلات السحابة والخدمات والهوية بتحقق محدود، والوصول إلى الواجهة البرمجية.",
             "pricing.html"),
            (["team", "teams", "examiners", "users", "seats", "enterprise", "فريق", "فرق", "مستخدمين", "فاحصين", "مقاعد", "شركة كبيرة"],
             "Team is for a DFIR team sharing cases, up to 10 examiners, with per-case membership. Enterprise covers larger teams with seats and terms as licensed. Administrators and the analysis runner take no seat.",
             "خطة Team لفريق تحقيق يتشارك القضايا حتى 10 فاحصين مع عضوية لكل قضية. وخطة Enterprise للفرق الأكبر بمقاعد وشروط حسب الترخيص. المسؤولون ومشغّل التحليل لا يحتاجون مقعدًا.",
             "pricing.html"),
            (["limit", "limits", "missing", "cannot", "can't", "not yet", "roadmap", "حدود", "قيود", "ناقص", "مش بيعمل", "لا يستطيع", "لسه"],
             f"We publish what {p} cannot do yet: {n} capabilities are built only in part, verified only on limited data, or not built at all, each listed with what is missing.",
             f"ننشر ما لا يستطيع {p} فعله حتى الآن: {n} قدرة مبنية جزئيًا أو متحقق منها على بيانات محدودة أو غير مبنية، وكل واحدة مذكور معها ما ينقصها.",
             "limits.html"),
            (["backup", "restore", "recovery", "disaster", "نسخ احتياطي", "استرجاع", "استعادة"],
             "A scripted drill backs up, destroys, restores and re-verifies a deployment, evidence hashes included.",
             "هناك تمرين مؤتمت يأخذ نسخة احتياطية، ثم يدمر التثبيت، ثم يستعيده ويتحقق منه من جديد بما في ذلك بصمات الأدلة.",
             "investigation.html#capabilities"),
            (["contact", "sales", "support", "email", "talk", "help", "تواصل", "مبيعات", "دعم", "ايميل", "بريد", "مساعدة", "اكلم"],
             ct_en + " Never send case evidence by email.", ct_ar + " لا ترسل أدلة القضايا بالبريد أبدًا.", "contact.html"),
            (["video", "watch", "see", "show me", "film", "فيديو", "شوف", "اشوف", "عرض", "فيلم"],
             f"The live demo is a one-minute film of a real case worked in the {p} console, on synthetic evidence.",
             f"العرض الحي فيلم مدته دقيقة لقضية حقيقية تم العمل عليها في واجهة {p} على أدلة اصطناعية.",
             "index.html#demo"),
            (["hello", "hi", "hey", "good morning", "اهلا", "أهلا", "مرحبا", "السلام", "هاي", "ازيك", "صباح"],
             f"Hello. Ask me about {p}: pricing, the free trial, installation, how evidence is protected, or what it cannot do yet.",
             f"أهلًا بك. اسألني عن {p}: الأسعار، التجربة المجانية، التثبيت، حماية الأدلة، أو ما لا يستطيع فعله حتى الآن.", ""),
            (["case assistant", "search case", "investigation assistant", "مساعد القضية", "مساعد التحقيق", "البحث في القضية"],
             "In the console, open a case and choose Assistant. Search the latest ten requests for findings, observations, hypotheses, correlations and timeline events. Each match links to its investigation. Keep case details out of this public chat.",
             "من الكونسول افتح القضية واختر Assistant. ابحث في آخر عشرة طلبات عن النتائج والملاحظات والفرضيات والروابط وأحداث الخط الزمني. كل نتيجة مرتبطة بالتحقيق الأصلي. لا تكتب تفاصيل القضية في محادثة الموقع العام.",
             "investigation.html"),
            (["who are you", "assistant", "bot", "ai", "language", "languages", "مين انت", "مساعد", "ذكاء", "لغة", "لغات", "عربي"],
             "I am the Ravnir site assistant. I answer from this website's verified text, in English and Arabic, typed or spoken. Keep case details out of this public chat. Voice input uses your browser's speech service.",
             "أنا مساعد موقع Ravnir. أجيب من النصوص الموثقة في هذا الموقع، بالعربية والإنجليزية، كتابةً أو صوتًا. لا تشارك تفاصيل القضايا هنا. الإدخال الصوتي يستخدم خدمة الكلام في متصفحك.", ""),
        ]
        return {"product": p, "remote": bool(self.cfg.get("ask_remote")), "entries": [{"k": k, "en": en, "ar": ar, "link": link} for k, en, ar, link in E],
                "fallback": {"en": f"I can only answer from this website. Try asking about pricing, the free trial, installation, evidence protection or the current limits, or contact us.",
                             "ar": "أستطيع الإجابة فقط من محتوى هذا الموقع. جرّب أن تسأل عن الأسعار أو التجربة المجانية أو التثبيت أو حماية الأدلة أو الحدود الحالية، أو تواصل معنا.",
                             "link": "contact.html"},
                "other": "I answer in English and Arabic for now. Please ask in one of them.",
                "suggest": {"en": ["Pricing", "Free trial", "Is my evidence sent anywhere?", "Which tools?"],
                            "ar": ["الأسعار", "التجربة المجانية", "هل الأدلة بتتبعت لأي مكان؟", "أدوات التحليل"]}}

    # ---- home ---------------------------------------------------------------------------------------------------------
    def caps_list(self) -> str:
        if len(self.claims) > MAX_GROUPS:
            raise SiteError(f"{len(self.claims)} capability groups; the page supports at most {MAX_GROUPS}")
        rows = []
        for i, g in enumerate(self.claims, 1):
            ic, _ = CAP_MEDIA[(i - 1) % len(CAP_MEDIA)]
            items = "".join(f'<li><h4>{e(c["title"])}</h4><p>{e(c["text"])}</p></li>' for c in g["items"])
            rows.append(f'<details{" open" if i == 1 else ""}><summary><span class="ti">{art(ic)}</span><b>{e(g["group"])}</b>'
                        f'<span class="chev" aria-hidden="true"></span></summary><ul class="cap-items">{items}</ul></details>')
        return f'<div class="caps-list">{"".join(rows)}</div>'

    def index(self) -> str:
        """Home page, in the order of a large vendor's home page: hero and film, overview and pillars (each pointing to its own page),
        the journey from intake to report, the live demo, the toolchain, figures, pricing, reviews, the limits, news."""
        self.caps_list()                      # fails the build early when there are too many groups
        p = e(self.cfg["product"])
        n_limits = len(self.public_rows())
        stories = "".join(
            f'<article class="story{" flip" if i % 2 else ""}"><div class="story-copy"><span class="bar-accent" aria-hidden="true"></span><h3>{e(t)}</h3>'
            f'<p>{e(d)}</p><a class="btn outline" href="{h}">{e(b)}</a></div>'
            f'<figure class="story-shot tilt"><img src="assets/media/tour/{img}" alt="{e(t)}: real screen from {p}, synthetic evidence" loading="lazy" width="1440" height="900">{caption(img)}</figure></article>'
            for i, (img, t, d, b, h) in enumerate(STORIES))
        marquee = "".join(f"<li>{t}</li>" for t in TOOLS)
        teaser = "".join(self.plan_card(x, compact=True) for x in self.prices())
        films = "".join(self.ad_card(f[0]) for f in FILMS)
        news = "".join(f'<a class="news" href="{href}"><span class="ni"><img src="assets/media/{img}" alt="" loading="lazy" width="720" height="450"></span>'
                       f'<span class="nk">{e(kind)}</span><h3>{e(t)}</h3><p>{e(d)}</p><span class="more">Learn more {icon("arrow", "arr")}</span></a>'
                       for kind, t, d, img, href in NEWS)
        pillars = "".join(f'<article><span class="pil-ico">{art(ic)}</span><h3>{e(t)}</h3><p>{e(d)}</p>'
                          f'<a class="btn outline" href="{h}">{e(b)}</a></article>' for ic, t, d, b, h in PILLARS)
        return f"""<section class="hero">
<video class="hero-video" autoplay muted loop playsinline preload="auto" poster="assets/media/hero-poster.jpg" aria-hidden="true">
<source src="assets/media/hero.webm" type="video/webm"><source src="assets/media/hero.mp4" type="video/mp4"></video>
<div class="hero-shade" aria-hidden="true"></div>
<div class="wrap hero-in">
<p class="kicker">The self-hosted DFIR platform</p>
<h1 class="flare-text">Every finding, traced back to the evidence</h1>
<p class="lede">Hash evidence the moment it lands. Analyse it in confinement. Hand over findings anyone can check, from the first byte
to the signed report.</p>
<div class="actions"><a class="btn flare" href="trial.html">Start 14-day free trial {icon("arrow", "arr")}</a>
<a class="btn glass" href="demo.html">{icon("play", "pl")}Watch the live demo</a></div>
<div class="hero-film" id="films">{films}</div>
</div>
</section>

<section class="band pillars3" id="overview" aria-labelledby="ov-h"><div class="wrap">
<div class="ov-head"><h2 id="ov-h" class="flare-text">The forensic platform for evidence that holds up</h2>
<p class="lede">{p} runs next to your evidence, on infrastructure you control, and keeps the proof behind every result.</p></div>
<div class="pil-grid">{pillars}</div>
</div></section>

<section class="band statement journey" aria-labelledby="st-h"><div class="wrap">
<h2 id="st-h" class="flare-text">From the first byte to a signed report</h2>
<p class="lede">One case, four steps. Each one leaves a record you can show to someone who does not trust the software.</p>
<div class="actions"><a class="btn white" href="investigation.html">Explore investigation</a></div>
<div class="stories">{stories}</div>
</div></section>

<section class="band dark demo" id="demo" aria-labelledby="demo-h"><div class="wrap">
<div class="center-head"><p class="kicker">Live demo</p><h2 id="demo-h">Watch {p} work a case from start to finish</h2>
<p class="lede">A real session in the {p} console: open a case, hash the evidence on intake, run an investigation and get findings
that show their basis.</p></div>
{self.reel()}
<p class="note">Every product frame is a real screen recording on synthetic evidence generated by our test suite; only the titles were added.</p>
<div class="actions center"><a class="btn outline" href="demo.html">Step through the demo</a></div>
</div></section>

<section class="band eco" aria-labelledby="eco-h"><div class="wrap">
<p class="eco-k">The {p} toolchain</p>
<h2 id="eco-h" class="flare-text">Built on engines examiners already trust</h2>
<p class="lede">{p} runs proven open tools inside its confinement and records the version and output of every run, so a result can be
repeated outside {p}.</p>
<div class="marquee"><ul>{marquee}</ul><ul aria-hidden="true">{marquee}</ul></div>
<div class="actions center"><a class="btn outline" href="investigation.html#capabilities">See every capability</a></div>
</div></section>

{self.stats()}

<section class="band" id="pricing" aria-labelledby="price-h"><div class="wrap">
<div class="center-head"><h2 id="price-h" class="flare-text">Plans that grow with your team</h2>
<p class="lede">{e(self.offer())}</p>{self.billing_switch()}</div>
<div class="plans compact">{teaser}</div>
<div class="actions center"><a class="btn outline" href="pricing.html">Compare all plans</a></div>
</div></section>
{self.reviews()}
<section class="band" aria-labelledby="hon-h"><div class="wrap"><div class="honest glass-card">
<div><h2 id="hon-h" class="flare-text">We publish what it cannot do yet</h2>
<p class="lede">{n_limits} capabilities are built only in part, verified only on limited data, or not built at all. They are listed with what is
missing, and none of them is advertised anywhere else on this site.</p>
<div class="actions"><a class="btn white" href="limits.html">See the current limits</a></div></div>
<div class="points stack">
<div><span class="ico">{art("server")}</span><h3>One installation per customer</h3><p>No shared cloud tenant. The API, runner, worker and console run next to your evidence store.</p></div>
<div><span class="ico">{art("users")}</span><h3>Your accounts</h3><p>Argon2id passwords, authenticator codes, deny-by-default roles and per-case membership.</p></div>
<div><span class="ico">{art("restore")}</span><h3>Tested recovery</h3><p>A scripted drill backs up, destroys, restores and re-verifies a deployment, evidence hashes included.</p></div>
</div>
</div></div></section>

<section class="band" aria-labelledby="new-h"><div class="wrap">
<div class="row-head"><div><h2 id="new-h">New in {p}</h2></div><a class="btn outline small" href="limits.html">What is still missing</a></div>
<div class="newsgrid">{news}</div>
</div></section>

<section class="cta"><div class="wrap"><h2>Try {p} free for 14 days</h2><p>On your own evidence, on your own infrastructure. No credit card.</p>
<div class="actions center"><a class="btn white" href="trial.html">Start free trial {icon("arrow", "arr")}</a><a class="btn glass" href="contact.html">Contact sales</a>
<a class="btn glass" href="pricing.html">View pricing</a></div></div></section>"""

    def product(self, key: str) -> str:
        """A product page laid out like a large vendor's: title bar, start cards, a visual, an announcement, an intro, sections with
        screens, a feature list and a closing section. Content comes from PRODUCTS; every statement there is a claim the site makes
        elsewhere too."""
        p = e(self.cfg["product"])
        d = PRODUCTS[key]
        sub = lambda s: e(s.replace("{p}", self.cfg["product"]))
        shot = lambda img, alt: (f'<figure class="pshot"><img src="assets/media/tour/{img}" alt="{sub(alt)}: real screen from {p}, synthetic evidence" '
                                 f'loading="lazy" width="1440" height="900">{caption(img)}</figure>')
        secs = "".join(f'<section class="psec" aria-labelledby="{sid}"><h2 id="{sid}">{sub(t)}</h2><p class="lede">{sub(x)}</p>{shot(img, t)}</section>'
                       for sid, t, x, img in d["sections"])
        feats = "".join(f'<article class="pfeat"><h3>{sub(t)}</h3><p class="pf-sub">{sub(s)}</p><p>{sub(x)}</p>{shot(img, t)}</article>'
                        for t, s, x, img in d["features"])
        ann_t, ann_h = d["announce"]
        visual = self.ad_card(FILMS[0][0]) if d.get("film") else shot(d["visual"], d["title"])
        closing = d["closing"](self) if callable(d["closing"]) else ""
        return f"""<section class="phero"><div class="wrap">
<p class="kicker">{sub(d["kicker"])}</p>
<h1>{sub(d["title"])}</h1>
<p class="lede">{sub(d["lede"])}</p>
<div class="pcards"><a class="pcard" href="trial.html"><b>Free trial <i class="pc-i" aria-hidden="true">&rsaquo;</i></b><span>Every feature free for 14 days, on your own infrastructure.</span></a>
<a class="pcard" href="demo.html"><b>Take the live demo <i class="pc-i" aria-hidden="true">&rsaquo;</i></b><span>Got five minutes? Watch a real case worked end to end.</span></a></div>
<div class="pvisual">{visual}</div>
<a class="pannounce" href="{ann_h}"><b>{sub(ann_t)}</b><span>Learn more {icon("arrow", "arr")}</span></a>
</div></section>

<div class="page product"><div class="wrap">
<section class="pintro" aria-labelledby="pi-h"><h2 id="pi-h">{sub(d["intro"][0])}</h2><p class="lede">{sub(d["intro"][1])}</p></section>
{secs}
<section class="pfeats" aria-labelledby="pf-h"><h2 id="pf-h">{sub(d["features_title"])}</h2>{feats}</section>
{closing}
</div></div>

<section class="cta"><div class="wrap"><h2>Try it on your own evidence</h2><p>Every feature free for 14 days, on your own infrastructure. No credit card.</p>
<div class="actions center"><a class="btn white" href="trial.html">Start free trial {icon("arrow", "arr")}</a><a class="btn glass" href="contact.html">Contact sales</a></div></div></section>"""

    def subnav(self, title: str, body: str) -> str:
        """The page's title bar with a menu of its sections, built from the h2 headings that carry an id."""
        heads = [(i, re.sub(r"<[^>]+>", "", t).strip()) for i, t in re.findall(r'<h2 id="([^"]+)"[^>]*>(.*?)</h2>', body, re.S)]
        heads = [(i, t) for i, t in heads if t]
        if len(heads) < 2:
            return ""
        links = "".join(f'<a href="#{i}">{t}</a>' for i, t in heads)
        return (f'<div class="subnav"><div class="wrap"><details><summary><span>{e(title)}</span><i class="sn-chev" aria-hidden="true"></i></summary>'
                f'<nav aria-label="On this page">{links}</nav></details></div></div>')

    def billing_switch(self) -> str:
        return ('<div class="billing" data-billing><button type="button" role="switch" aria-checked="true" aria-label="Annual billing">'
                '<i aria-hidden="true"></i><span class="seg-m">Monthly</span><span class="seg-a">Annual <em>2 months free</em></span></button></div>')

    def plan_card(self, x: dict, compact: bool = False) -> str:
        feats = PLAN_FEATURES.get(x["id"], [])
        flist = "" if compact else "<ul class=feat>" + "".join(f"<li>{icon('check')}{e(f)}</li>" for f in feats) + "</ul>"
        unit = e(x.get("unit", "per month"))
        if x["custom"]:
            price = f'<div class="price"><b class="custom">Custom</b><span class="unit">Seats and terms as licensed</span></div>'
            cta = '<a class="btn dark-btn" href="contact.html">Contact sales</a>'
        else:
            d = self.cfg.get("launch_discount_percent") or 0
            was = (f'<s data-m="${x["list"]["monthly"]}" data-a="${x["list"]["annual"]}">${x["list"]["annual"]}</s>') if d else ""
            save = (x["now"]["monthly"] - x["now"]["annual"]) * 12
            per = "per examiner" if "examiner" in x.get("unit", "") else ""
            keep = (f'<span class="save" data-m="Annual billing saves ${save} a year{(" " + per) if per else ""}" '
                    f'data-a="You save ${save} a year{(" " + per) if per else ""}">You save ${save} a year{(" " + per) if per else ""}</span>') if save > 0 else ""
            price = (f'<div class="price">{was}<b data-m="${x["now"]["monthly"]}" data-a="${x["now"]["annual"]}" data-lm="${x["list"]["monthly"]}" data-la="${x["list"]["annual"]}">${x["now"]["annual"]}</b>'
                     f'<span class="unit">{unit}<span class="bill" data-m="billed monthly" data-a="billed annually">billed annually</span></span>{keep}</div>')
            portal = self.portal() if self.cfg.get("online_checkout") else ""
            buy = (f'<a class="btn line" href="{e(portal)}/portal/buy?plan={e(x["id"])}&amp;cycle=annual" data-buy="{e(x["id"])}">Subscribe to {e(x["name"])}</a>'
                   if portal else f'<a class="btn line" href="contact.html?plan={e(x["id"])}">Buy {e(x["name"])}</a>')
            cta = f'<a class="btn flare" href="trial.html">Start free trial</a>{buy}'
        badge = f'<span class="badge">{e(x["badge"])}</span>' if x.get("badge") else ""
        return (f'<div class="plan{" pop" if x.get("badge") else ""}">{badge}<h3>{e(x["name"])}</h3>'
                f'<p class="pfor">{e(x["for_short"] if compact and x.get("for_short") else x["for"])}</p>{price}<div class="pcta">{cta}</div>{flist}</div>')

    def compare(self) -> str:
        """Plan comparison, derived from PLAN_FEATURES so the table and the cards cannot disagree."""
        tiers = [x for x in self.prices()]
        ids = [x["id"] for x in tiers]
        seats = {"individual": "1", "professional": "1", "team": "Up to 10", "enterprise": "As licensed"}
        skip = ("Everything in", "1 examiner", "Up to 10 examiners", "Examiners as licensed")
        rows, seen = [], set()
        for i, t in enumerate(ids):
            for f in PLAN_FEATURES.get(t, []):
                if f.startswith(skip) or f in seen:
                    continue
                seen.add(f)
                rows.append((f, i))
        yes = f'<span class="yes">{icon("check")}<span class="sr">Included</span></span>'
        no = '<span class="no" aria-hidden="true"></span><span class="sr">Not included</span>'
        head = "".join(f'<th scope="col"{" class=pop" if x.get("badge") else ""}>{e(x["name"])}</th>' for x in tiers)
        body = ('<tr><th scope="row">Examiners</th>' + "".join(f"<td>{e(seats.get(t, ''))}</td>" for t in ids) + "</tr>"
                + "<tr><th scope=\"row\">Cases</th>" + "<td>Unlimited</td>" * len(ids) + "</tr>"
                + "".join(f'<tr><th scope="row">{e(f)}</th>' + "".join(f"<td>{yes if j >= i else no}</td>" for j in range(len(ids))) + "</tr>"
                          for f, i in rows))
        return ('<p class="cmp-hint">Swipe the table sideways to see every plan.</p>' + f'<div class="cmp-wrap" tabindex="0" role="region" aria-labelledby="cmp-h"><table class="cmp"><thead><tr><th scope="col">'
                f'<span class="sr">Feature</span></th>{head}</tr></thead><tbody>{body}</tbody></table></div>')

    def ad_card(self, name: str) -> str:
        """One film (scripts/promo_ad.py: real console screens on synthetic evidence), opened in the lightbox."""
        _, title, line = next(f for f in FILMS if f[0] == name)
        title = title.replace("{p}", self.cfg["product"])
        return (f'<button type="button" class="adcard" data-film="{name}" data-t="0" aria-haspopup="dialog">'
                f'<img src="__UP__assets/media/{name}-poster.jpg" alt="" width="1280" height="720" loading="lazy">'
                f'<span class="ad-shade" aria-hidden="true"></span><span class="ad-copy"><span class="ad-t">{e(title)}</span>'
                f'<span class="ad-s">{e(line)}</span></span><span class="ad-play" aria-hidden="true">{icon("play")}</span>'
                f'<span class="sr">Play the film</span></button>')

    def lightbox(self) -> str:
        p = e(self.cfg["product"])
        return (f'<dialog class="lightbox" id="ad-box" aria-label="{p} film" data-base="__UP__assets/media/"><div class="lb-in">'
                f'<button class="lb-x" type="button" aria-label="Close the film">{icon("close")}</button>'
                '<video controls playsinline preload="none"></video>'
                f'<p class="lb-note">A dramatised scene with AI-generated actors. For real {p} screens, watch the <a href="__UP__demo.html">live demo</a>.</p></div></dialog>')

    def demo(self) -> str:
        p = e(self.cfg["product"])
        steps = "".join(f'<li><figure><img src="assets/media/tour/{img}" alt="{e(t)}: real screen from {p}, synthetic evidence" loading="lazy" '
                        f'width="1440" height="900"></figure><div><span class="sn">{i}</span><h3>{e(t)}</h3><p>{e(d)}</p></div></li>'
                        for i, (img, t, d) in enumerate(TOUR, 1))
        return self.head("Live demo", f"Watch {p} work a real case on synthetic evidence, from sign-in to a signed report.",
                         f'<a class="btn flare" href="trial.html">Start 14-day free trial {icon("arrow", "arr")}</a>') + f"""
<div class="page">
<section class="band" aria-labelledby="film-h"><div class="wrap">
<div class="sec-head"><h2 id="film-h" class="flare-text">The whole case, start to finish</h2><p>A real session in the {p} console. Only the
titles were added.</p></div>
{self.reel()}
</div></section>
<section class="band" aria-labelledby="steps-h"><div class="wrap">
<div class="sec-head"><h2 id="steps-h">Step through it</h2><p>The same session, one screen at a time.</p></div>
<ol class="tour-steps">{steps}</ol>
</div></section>
<section class="cta"><div class="wrap"><h2>Try it on your own evidence</h2><p>Every feature free for 14 days, on your own infrastructure. No credit card.</p>
<div class="actions center"><a class="btn white" href="trial.html">Start free trial {icon("arrow", "arr")}</a><a class="btn glass" href="index.html#films">Watch the film</a></div></div></section>
</div>"""

    def head(self, title: str, lede: str = "", actions: str = "") -> str:
        """Inner-page title over the same moving background as the home page. __UP__ is replaced by page() with the path prefix."""
        return ('<section class="pagehead"><video class="ph-video" autoplay muted loop playsinline preload="metadata" '
                'poster="__UP__assets/media/hero-poster.jpg" aria-hidden="true"><source src="__UP__assets/media/hero.webm" type="video/webm">'
                '<source src="__UP__assets/media/hero.mp4" type="video/mp4"></video><div class="ph-shade" aria-hidden="true"></div>'
                f'<div class="wrap"><span class="bar-accent" aria-hidden="true"></span><h1>{e(title)}</h1>'
                f'{f"<p class=lede>{lede}</p>" if lede else ""}{f"<div class=actions>{actions}</div>" if actions else ""}</div></section>')

    def reel(self) -> str:
        """The demo film (a real screen recording), as on the home page."""
        p = e(self.cfg["product"])
        return f"""<div class="stage"><div class="player reel">
<video autoplay muted loop playsinline preload="metadata" poster="__UP__assets/media/demo-poster.jpg" aria-label="One-minute film of a real case worked in the {p} console: case, evidence intake, integrity check, investigation, detections, findings, timeline, report, threat hunt and incident response">
<source src="__UP__assets/media/demo.webm" type="video/webm"><source src="__UP__assets/media/demo.mp4" type="video/mp4"></video>
<button class="vid-toggle reel-toggle" type="button" aria-pressed="false" aria-label="Pause the demo film"><span class="i-pause">{icon("pause")}</span><span class="i-play">{icon("play")}</span></button>
<span class="live-pill" aria-hidden="true"><i></i>Live product recording</span></div></div>"""

    def stats(self, cls: str = "") -> str:
        p = e(self.cfg["product"])
        return f"""<section class="stats{f" {cls}" if cls else ""}" aria-label="Facts about {p}"><div class="wrap">
<div><b data-count="37364">37,364</b><span>real Windows event records validate the Sigma engine</span></div>
<div><b data-count="3">3</b><span>hashes computed as evidence streams in</span></div>
<div><b data-count="0">0</b><span>bytes of evidence sent to us</span></div>
<div><b data-count="2">2</b><span>people approve and verify each response task</span></div>
</div></section>"""

    def reviews(self) -> str:
        """Customer reviews from site/reviews.json. Only entries the reviewer approved (approved: true, with their own words) are shown;
        nothing is shown until there is at least one."""
        shown = [r for r in self.review_data if r.get("approved") is True and str(r.get("text", "")).strip() and str(r.get("name", "")).strip()]
        write = (f'<div class="actions center"><a class="btn pill" href="{e(self.portal())}/portal/review">Write a review {icon("arrow", "arr")}</a></div>'
                 if self.portal() else "")
        if not shown:
            return (f'<section class="band" aria-labelledby="rev-h"><div class="wrap"><div class="center-head"><p class="kicker dark">Reviews</p>'
                    f'<h2 id="rev-h">Used {e(self.cfg["product"])}? Tell other examiners</h2><p class="lede">Reviews are written by customers '
                    f'from their portal account and published after we check them.</p></div>{write}</div></section>') if write else ""
        cards = []
        for r in shown:
            n = r.get("stars")
            stars = (f'<span class="stars" role="img" aria-label="{int(n)} out of 5">' + icon("star") * int(n) + "</span>") if isinstance(n, int) and 1 <= n <= 5 else ""
            initials = "".join(w[0] for w in str(r["name"]).split()[:2]).upper()
            role = " ".join(x for x in (r.get("role", ""), r.get("org", "")) if x)
            cards.append(f'<figure class="review">{stars}<blockquote>{e(r["text"])}</blockquote><figcaption><span class="av" aria-hidden="true">{e(initials)}</span>'
                         f'<span><b>{e(r["name"])}</b>{f"<small>{e(role)}</small>" if role else ""}</span></figcaption></figure>')
        return f"""<section class="band" aria-labelledby="rev-h"><div class="wrap">
<div class="center-head"><p class="kicker dark">Reviews</p><h2 id="rev-h">What examiners say about {e(self.cfg["product"])}</h2></div>
<div class="reviews">{"".join(cards)}</div>{write}</div></section>"""

    def public_rows(self) -> list[tuple]:
        """(code, capability, gap) for the limits page: every row that is not V, in customer wording.

        site/limits_public.json may rewrite a row's text and may hide rows about our own business (website, portal), never a product
        capability. Every key must match exactly one row that is not V, so a stale entry fails the build; and what is published may
        not contain internal ledger markers (phase numbers, owner tasks, repository paths, commit ids)."""
        names = {"I", "P", "M", "B", "D"}
        hide, rewrite = self.public.get("hide", {}), self.public.get("rows", {})
        nv = []
        for r in self.rows:
            code = r["status"].split()[0].rstrip(",") if r["status"] else ""
            if code not in names and code != "V":
                raise SiteError(f"ledger row {r['capability'][:60]!r} has an unknown status {r['status']!r}")
            if code in names:
                nv.append((code, r))
        used = {}
        for key in list(hide) + list(rewrite):
            hits = [r for _, r in nv if r["capability"].startswith(key)]
            if len(hits) != 1:
                raise SiteError(f"limits_public.json key {key!r} matches {len(hits)} rows that are not V (need exactly 1)")
            used[key] = hits[0]["capability"]
        out = []
        for code, r in nv:
            if any(used[k] == r["capability"] for k in hide):
                continue
            o = next((rewrite[k] for k in rewrite if used[k] == r["capability"]), {})
            cap, gap = o.get("capability", r["capability"]), o.get("gap", r["gap"])
            leak = INTERNAL.search(cap + " " + gap)
            if leak:
                raise SiteError(f"limits row {r['capability'][:60]!r} would publish an internal note ({leak.group(0)!r}); "
                                "give it customer wording in site/limits_public.json")
            out.append((code, cap, gap))
        return out

    def limits(self) -> str:
        names = {"I": "Limited verification", "P": "Partial", "M": "Not built yet", "B": "Blocked", "D": "Deferred"}
        out = [f'<tr><td>{_md_inline(cap)}</td><td><span class="tag {code}">{e(names[code])}</span></td><td>{_md_inline(gap)}</td></tr>'
               for code, cap, gap in self.public_rows()]
        return self.head("Current limits", "Generated from our launch ledger when this site was built. Every capability below is not built, "
                         "only partly built, or not yet verified to the standard we require before we advertise it.") + f"""
<div class="page"><div class="wrap">
<p class="muted">Nothing on this page is advertised elsewhere on this site. {len(out)} entries.</p>
<table class="limits-table"><thead><tr><th scope="col">Capability</th><th scope="col">State</th><th scope="col">What is missing</th></tr></thead>
<tbody>{''.join(out)}</tbody></table></div></div>"""

    def security(self) -> str:
        p = e(self.cfg["product"])
        report = (f"Write to {self.mail_link('support_email')}." if self.known('support_email')
                  else "The address for security reports is published with the first release.")
        return self.head("Security built into every case", f"How {p} keeps evidence intact and keeps analysis tools contained.",
                         f'<a class="btn flare" href="trial.html">Start free trial {icon("arrow", "arr")}</a><a class="btn pill" href="#controls">See the controls</a>') + f"""
<div class="page">
<section class="band" id="controls" aria-labelledby="c-h"><div class="wrap">
<div class="sec-head"><h2 id="c-h" class="flare-text">Four controls protect every case</h2><p>They are part of the product, not settings you have to remember.</p></div>
<div class="points two">
<div><span class="ico">{art("vault")}</span><h3>Your evidence stays with you</h3><p>{p} runs on infrastructure you control. Evidence is never sent to us. Licences are verified locally, and
support bundles are created on your side for you to read before you decide to send them. They contain no evidence.</p></div>
<div><span class="ico">{art("shield")}</span><h3>Analysis tools are confined</h3><p>Third-party analysis tools run on read-only private copies of the evidence, under Landlock file-system rules, a seccomp
filter, resource limits, an isolated network namespace and a timeout. Each result records the isolation that applied. Malware samples
are analysed statically and are never executed. Tool confinement needs a Linux host; other operating systems have no confinement backend yet.</p></div>
<div><span class="ico">{art("chain")}</span><h3>Integrity you can check</h3><p>Evidence is hashed on intake and re-hashed after analysis. Actions are recorded in a hash-chained audit log. Case exports are
signed, and a standalone verifier checks every file against the signed manifest.</p></div>
<div><span class="ico">{art("users")}</span><h3>Accounts and approvals</h3><p>Passwords are hashed with Argon2id, authenticator codes are supported, and roles deny by default. Administrators are kept apart
from examiners, and response tasks need approval and verification by a second person.</p></div>
</div></div></section>
{self.stats("inline")}
<section class="band" aria-labelledby="see-h"><div class="wrap">
<div class="sec-head"><h2 id="see-h">See the controls at work</h2><p>A real session in the {p} console, on synthetic evidence: intake hashing, the integrity check and a confined investigation.</p></div>
{self.reel()}
</div></section>
<section class="band" aria-labelledby="vr-h"><div class="wrap">
<div class="story"><div class="story-copy"><span class="bar-accent" aria-hidden="true"></span><h2 id="vr-h">Reporting a vulnerability</h2>
<p>{report} Please do not include real case evidence in reports.</p><a class="btn pill" href="limits.html">See what is still limited {icon("arrow", "arr")}</a></div>
<div class="vr-card"><h3>What to include</h3><ul class="feat">
<li>{icon("check")}The Ravnir version and your operating system.</li><li>{icon("check")}The steps that show the problem, on test data.</li>
<li>{icon("check")}What you expected and what happened instead.</li></ul></div></div>
</div></section>
</div>"""

    def pricing(self) -> str:
        if self.cfg.get("pricing_mode") not in ("public", "contact"):
            raise SiteError("pricing_mode must be 'public' or 'contact'")
        if self.cfg.get("pricing_mode") == "contact":
            plans = "".join(f'<div class="plan"><h3>{e(x["name"])}</h3><p class="pfor">{e(x["for"])}</p><div class="pcta"><a class="btn line" '
                            f'href="contact.html">Request a quote</a></div></div>' for x in self.cfg["plans"])
            return self.head("Pricing", "Prices are quoted on request.") + f'<div class="page"><div class="wrap"><div class="plans">{plans}</div></div></div>'
        days = self.cfg.get("trial_days", 14)
        p = e(self.cfg["product"])
        trial = (f'<div class="plan trial"><h3>Free trial</h3><p class="pfor">Try everything first, on your own evidence</p><div class="price"><b>Free</b>'
                 f'<span class="unit">for {days} days<span class="bill">no credit card</span></span></div><div class="pcta">'
                 f'<a class="btn flare" href="trial.html">Start free trial</a></div><ul class="feat">'
                 + "".join(f"<li>{icon('check')}{e(f)}</li>" for f in PLAN_FEATURES["trial"]) + "</ul></div>")
        cards = trial + "".join(self.plan_card(x) for x in self.prices())
        d = self.cfg.get("launch_discount_percent") or 0
        return self.head("Plans that grow with your team", f"Simple plans for one examiner up to a whole DFIR team. {e(self.offer())}") + f"""
<div class="page">
<section class="band" aria-label="Plans"><div class="wrap">
{self.offer_banner()}<div class="center-head">{self.billing_switch()}</div>
<div class="plans">{cards}</div></div></section>
<section class="band" aria-labelledby="how-h"><div class="wrap">
<div class="sec-head"><h2 id="how-h" class="flare-text">How buying works</h2></div>
<div class="points">
<div><span class="ico">{art("card")}</span><h3>How the launch offer works</h3><p>{f"Prices shown are {d}% below the list price, which is struck through. The discount applies to your first year; from the second year the list price applies." + (f" The offer ends on {self.offer_ends.day} {self.offer_ends.strftime('%B %Y')}: subscribe by then to keep it." if self.offer_ends else "") if d else "Prices shown are list prices."}</p></div>
<div><span class="ico">{art("clock")}</span><h3>When the trial ends</h3><p>Your installation becomes read-only. Cases and evidence stay available to read, verify and export. Nothing is deleted.</p></div>
<div><span class="ico">{art("doc")}</span><h3>Paying</h3><p>Prices are in US dollars per examiner, excluding tax. Administrators and the analysis runner take no seat. {"Choose Subscribe, sign in to your portal and pay on Paddle's secure page. Your licence appears in the portal and arrives by email." if (self.cfg.get("online_checkout") and self.portal()) else "Online checkout is not open yet: choose Buy and we send you an invoice and a signed licence."}</p></div>
</div></div></section>
<section class="band" aria-labelledby="cmp-h"><div class="wrap">
<div class="sec-head"><h2 id="cmp-h" class="flare-text">Compare plans</h2><p>Every plan includes the full investigation workflow. Higher plans add
collection, integrations and teamwork. The free trial includes all of it.</p></div>
{self.compare()}
</div></section>
<section class="band" aria-labelledby="pd-h"><div class="wrap">
<div class="sec-head"><h2 id="pd-h">See what every plan includes</h2><p>A real case worked in the {p} console, from intake to a signed report.</p></div>
<div class="adsolo">{self.ad_card(FILMS[0][0])}</div>
</div></section>
</div>"""

    def trial(self) -> str:
        p, c, days = e(self.cfg["product"]), self.cfg, self.cfg.get("trial_days", 14)
        mail = e(self.known("contact_email"))
        if self.portal():
            pu = e(self.portal())
            steps = f"""<ol class="steps">
<li><span class="sn">1</span><h3>Enter your work email</h3><p>Start with your email. You sign in if you already have an account, or create one in a minute.
No credit card.</p><a class="btn flare small" href="{pu}/start">Start my free trial</a></li>
<li><span class="sn">2</span><h3>Activate your account</h3><p>We email you a link. One click confirms your address and opens your portal.</p></li>
<li><span class="sn">3</span><h3>Choose a plan, download, load the licence</h3><p>Your portal has the installers and your {days}-day trial licence, signed by us the moment
you ask for it. An administrator loads it in the console; it is verified offline, so {p} never contacts us.</p>
<a class="btn line small" href="{pu}/start">Sign in to your portal</a></li>
</ol>"""
        else:
            steps = f"""<ol class="steps">
<li><span class="sn">1</span><h3>Install {p}</h3><p>Run it on a Linux server with Docker, or as a workstation on Windows, macOS or Linux. Your evidence stays on your machines.</p>
<a class="btn line small" href="download.html">Installation options</a></li>
<li><span class="sn">2</span><h3>Ask for your trial licence</h3><p>Email us your organisation name. You receive a licence signed by us, valid for {days} days, usually the same working day.</p>
{f'<a class="btn flare small" href="mailto:{mail}?subject={p}%20free%20trial">Request trial licence</a>' if mail else '<a class="btn flare small" href="contact.html">Request trial licence</a>'}</li>
<li><span class="sn">3</span><h3>Load it and start a case</h3><p>An administrator loads the licence in the console. It is verified offline, so {p} never contacts us.</p></li>
</ol>"""
        return self.head(f"Start your {days}-day free trial", f"Every feature of {p}, on your own infrastructure. No credit card, no sales call needed.") + f"""
<div class="page">
<section class="band" aria-labelledby="st-h"><div class="wrap">
<div class="sec-head"><h2 id="st-h" class="flare-text">Three steps to your first case</h2></div>
{steps}
</div></section>
<section class="band" aria-labelledby="tw-h"><div class="wrap">
<div class="sec-head"><h2 id="tw-h">What your trial looks like</h2><p>A real session in the {p} console, on synthetic evidence.</p></div>
{self.reel()}
</div></section>
<section class="band" aria-label="Trial terms"><div class="wrap">
<div class="trial-incl"><div><h2>Included in the trial</h2><ul class="feat">{"".join(f"<li>{icon('check')}{e(f)}</li>" for f in PLAN_FEATURES["trial"])}</ul></div>
<div><h2>After {days} days</h2><p>Choose a plan to keep working. If you do not, the installation becomes read-only: cases and evidence stay readable and
exportable, and nothing is deleted.</p><div class="actions"><a class="btn line" href="pricing.html">See plans and launch prices</a></div></div></div>
</div></section>
</div>"""

    def download(self) -> str:
        m = self.manifest
        p = e(self.cfg["product"])
        ways = f"""<section class="band" aria-labelledby="ways-h"><div class="wrap">
<div class="sec-head"><h2 id="ways-h" class="flare-text">Two ways to run {p}</h2></div>
<div class="points two">
<div><span class="ico">{art("server")}</span><h3>Server</h3><p>A Linux server with Docker runs the API, the analysis runner, the worker and the console next to your evidence store. Tool confinement needs a Linux host.</p></div>
<div><span class="ico">{art("laptop")}</span><h3>Workstation</h3><p>One examiner on Windows, macOS or Linux. Your evidence stays on your machine and the licence is verified offline.</p></div>
</div></div></section>"""
        if not m:
            cards = "".join(f'<div><span class="ico">{art("download")}</span><h3>{name}</h3><p class="none">Not published yet.</p></div>' for name, _ in PLATFORMS)
            portal = (self.cfg.get("portal_url") or "").rstrip("/")
            if portal:
                lede = ("Downloads live in your Ravnir account, next to your licence. There is no public release yet: sign in or start your "
                        "trial now, and we email you the day the first build is ready.")
                cta = (f'<a class="btn flare" href="{e(portal)}/start?next=/portal/downloads">Sign in to download {icon("arrow", "arr")}</a>'
                       f'<a class="btn line" href="{e(portal)}/start">Start your free trial</a>')
            else:
                lede = "There is no public release yet. Evaluation builds are provided on request."
                cta = f'<a class="btn flare" href="contact.html">Request an evaluation {icon("arrow", "arr")}</a>'
            return self.head("Download", lede, cta) + f"""
<div class="page">
<section class="band" aria-label="Installers"><div class="wrap"><div class="dl">{cards}</div>
<p class="muted">Every published file will be listed here with its SHA-256 and signature instructions. Nothing is offered for download
before it has passed our release gate.</p></div></section>
{ways}
</div>"""
        cards = []
        for name, keys in PLATFORMS:
            files = [f for f in m["files"] if any(k in str(f.get("platform", "")).lower() for k in keys)]
            body = "".join(f'<div class="file"><a href="{e(f["url"])}">{e(f["name"])}</a><span class="muted"> {e(f["platform"])}</span>'
                           f'<code class="hash">SHA-256 {e(f["sha256"])}</code></div>' for f in files) or '<p class="none">Not available for this platform in this release.</p>'
            cards.append(f'<div><span class="ico">{art("download")}</span><h3>{name}</h3>{body}</div>')
        return self.head(f"Download {m['version']}", f"Released {e(m['date'])}.") + f"""
<div class="page">
<section class="band" aria-label="Installers"><div class="wrap"><div class="dl">{''.join(cards)}</div>
<div class="prose"><h2>Verify before installing</h2><p>{e(m.get('verify', 'Compare the SHA-256 of the file you downloaded with the value above.'))}</p></div></div></section>
{ways}
</div>"""

    def contact(self) -> str:
        sales, support = self.mail_link("contact_email"), self.mail_link("support_email")
        later = "<p>Our sales and support addresses are published with the first release.</p>"
        portal = (f'<p class="muted">You can already <a href="{e(self.portal())}/start">create an account</a> and start a free trial '
                  "without writing to us.</p>") if self.portal() else ""
        return self.head("Talk to us", "Purchases, free trials, quotes and support.") + f"""
<div class="page">
<section class="band" aria-label="Contact"><div class="wrap"><div class="points two">
<div><span class="ico">{art("mail")}</span><h3>Sales, purchases and trials</h3><p class="plan-note" data-plan-note hidden></p>{f"<p>{sales.replace('<a ', '<a data-plan ', 1)}</p>" if sales else later}<p class="muted">Tell us the plan, the number of examiners and the kinds of evidence you handle. We reply with an invoice or a trial licence.</p>{portal}</div>
<div><span class="ico">{art("shield")}</span><h3>Support for customers</h3>{f"<p>{support}</p>" if support else later}<p class="muted">Attach a diagnostic bundle if you have one. Never send case evidence by email.</p></div>
</div></div></section>
<section class="band" aria-labelledby="nx-h"><div class="wrap">
<div class="sec-head"><h2 id="nx-h">Prefer to look first?</h2><p>Start the free trial or read what {e(self.cfg["product"])} cannot do yet before you write to us.</p></div>
<div class="actions"><a class="btn flare" href="trial.html">Start free trial {icon("arrow", "arr")}</a><a class="btn pill" href="limits.html">See the current limits</a></div>
</div></section>
</div>"""

    def legal(self, kind: str) -> str:
        title = LEGAL[kind]
        src = SITE / "legal" / f"{kind}.html"
        if not src.exists():
            raise SiteError(f"site/legal/{kind}.html is missing")
        text = TOKEN.sub(lambda mt: e(self.cfg.get(mt.group(1), f"[{mt.group(1)}]")), src.read_text(encoding="utf-8"))
        note = "" if self.cfg.get("legal_reviewed") else (
            '<p class="notice" role="note"><strong>Draft, requires legal review.</strong> This text was prepared from how the product '
            'works and has not been reviewed by a lawyer. It is not yet a binding document.</p>')
        return self.head(title) + f'<div class="page"><div class="wrap prose">{note}{text}</div></div>'

    def licenses(self) -> str:
        return self.head("Third-party licences") + """<div class="page"><div class="wrap prose">
<h2>This website</h2>
<p>Typeface: Archivo, copyright 2020 The Archivo Project Authors, licensed under the SIL Open Font License 1.1
(<a href="../assets/archivo-OFL.txt">licence text</a>).</p>
<h2>The software</h2>
<p>Each release ships a software bill of materials and the licence texts of every bundled component. The Python and JavaScript
dependencies bundled today are under permissive licences (MIT, BSD, Apache-2.0, ISC, PSF, MIT-CMU). The Node.js runtime is
distributed under its own licence, included in the bundle.</p>
<p>Third-party analysis tools are not shipped with the product and are licensed to you by their authors: The Sleuth Kit, capa,
FLOSS, ExifTool, qpdf, Volatility 3 and tshark. Sigma rules from the SigmaHQ project are not redistributed.</p></div></div>"""

    def build(self, out: Path) -> list[str]:
        pages = {"index.html": ("Digital forensics and incident response", self.index()), "limits.html": ("Current limits", self.limits()),
                 "security.html": ("Security", self.security()), "pricing.html": ("Pricing", self.pricing()),
                 "download.html": ("Download", self.download()), "contact.html": ("Contact", self.contact()), "trial.html": ("Free trial", self.trial()),
                 "demo.html": ("Live demo", self.demo()),
                 "investigation.html": ("Evidence and investigation", self.product("investigation.html")),
                 "response.html": ("Hunting and response", self.product("response.html")),
                 "legal/licenses.html": ("Third-party licences", self.licenses())}
        pages.update({f"legal/{k}.html": (v, self.legal(k)) for k, v in LEGAL.items()})
        if out.exists():
            shutil.rmtree(out)
        (out / "legal").mkdir(parents=True)
        for path, (title, body) in pages.items():
            (out / path).write_text(self.page(path, title, body, intro=True), encoding="utf-8")
        shutil.copyfile(SITE / "style.css", out / "style.css")
        shutil.copyfile(SITE / "site.js", out / "site.js")
        shutil.copyfile(SITE / "intro.js", out / "intro.js")
        (out / "ask-kb.js").write_text("/* Generated by scripts/build_site.py from the site's verified text. */\nwindow.RAVNIR_ASK = "
                                       + json.dumps(self.ask_kb(), ensure_ascii=False) + ";\n", encoding="utf-8")
        shutil.copytree(SITE / "assets", out / "assets")
        return sorted(pages)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", default=str(ROOT / "dist" / "site"))
    ap.add_argument("--release", action="store_true")
    ap.add_argument("--release-manifest")
    a = ap.parse_args(argv)
    cfg = json.loads((SITE / "site.json").read_text(encoding="utf-8"))
    claims = json.loads((SITE / "claims.json").read_text(encoding="utf-8"))
    rows = parse_ledger(LEDGER.read_text(encoding="utf-8"))
    manifest = json.loads(Path(a.release_manifest).read_text(encoding="utf-8")) if a.release_manifest else None
    try:
        check_claims(claims, rows)
        if a.release:
            check_release(cfg, manifest)
        public = json.loads((SITE / "limits_public.json").read_text(encoding="utf-8"))
        reviews = json.loads((SITE / "reviews.json").read_text(encoding="utf-8")).get("reviews", [])
        site = Site(cfg, claims, rows, manifest, draft=not a.release, public=public, reviews=reviews)
        pages = site.build(Path(a.out))
        # Facts for the server-side assistant (api/ask.py). Kept in the repository too: tests check it matches the site.
        (ROOT / "api" / "ask_kb.json").write_text(json.dumps(site.ask_facts(), ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    except SiteError as ex:
        print(f"site build refused: {ex}", file=sys.stderr)
        return 1
    print(json.dumps({"out": a.out, "pages": pages, "claims": sum(len(g["items"]) for g in claims), "release": a.release}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
