# Website

`scripts/build_site.py` builds the public website from `site/` into `dist/site/`. The output is static HTML with one stylesheet, one
self-hosted typeface (Archivo, SIL OFL 1.1), self-hosted videos and two small first-party scripts (`site.js`, `intro.js`). It has no
cookies, no storage, no third-party fonts, scripts or analytics, and a Content-Security-Policy that allows only its own scripts,
stylesheet, images, media and font. Every page reads correctly without JavaScript.

## Design

Palette ("flare"): navy night `#050816` / `#0a1030` / `#111a44`, and one warm gradient, amber `#FFB13B` to flame `#FF6B35` to rose
`#E5265C`. The logo is the split V: a white bar and a flare bar. The web console uses the same palette.

The home page, in order:

1. **Entry intro**, on every page (3D, about 3.5 s): the mark flies in from depth and settles, the name rises letter by letter over the original
   brand glow, then the overlay clears. `intro.js` runs before the first paint and plays it whenever the site is opened from
   outside (a link, a search, a typed address, a reload), not when moving between our pages. Under reduced motion it is a still title card. It
   uses only `document.referrer` (the site sends a referrer to itself only, `Referrer-Policy: same-origin`) and the navigation type;
   nothing is stored. It can be skipped with the button, a click or Escape, and removes itself after 6 s whatever happens.
2. **Hero** with a looping background video that starts on arrival and keeps playing (no pause button). The loop is rendered by `scripts/hero_video.py` (flowing ribbons in
   the brand colours, no stock footage, no white): `python3 scripts/hero_video.py OUT` writes 480 frames, then
   `ffmpeg -framerate 30 -i OUT/frames/%04d.png -vf scale=1600:900:flags=lanczos -c:v libx264 -crf 26 -preset slow -pix_fmt yuv420p
   -movflags +faststart -an hero.mp4` and the same with `-c:v libvpx-vp9 -crf 50 -b:v 0 -row-mt 1` for `hero.webm`. CSS adds a slow
   camera drift.
3. A statement, then four stories (accent bar, heading, real screen that tilts in from 3D, short copy, one button). Each story
   repeats only claims already verified elsewhere on the page.
4. **Live demo**: a one-minute film that plays by itself while on screen, loops, and pauses off screen. It tilts up in 3D as it
   scrolls into view. Every product frame is a real screen recording; see "Demo film" below.
5. Platform rings, figures, capabilities (one row per group that opens with a chevron), security, pricing teaser, what's new,
   honest limits, call to action. Every section uses the same night navy; there are no light sections.

Customer reviews come from `site/reviews.json`. A review is published only when `approved` is true and `text` holds the reviewer's own
words. Customers write reviews themselves in the portal (`/portal/review`, signed in, with a star rating and a confirmation that they wrote
it and agree to its publication); an admin publishes or rejects each one at `/admin/reviews`; `python3 scripts/pull_reviews.py
https://portal.example.com` copies the published ones into `site/reviews.json`. `draft` entries are suggestions and are never shown.
When the portal URL is set, the home page shows a "Write a review" button even before the first review.

Motion: every section rises into view as it is scrolled to (cards one after another, screens and cards tilting in from 3D), numbers count
up when they come into view, and every inner page has the moving hero background under its title and, on pricing, trial and security,
the demo film. With reduced motion turned on, content still fades in, numbers still count and the tool names still scroll slowly; only
3D tilts, slides and the background zoom are dropped.

## Ask Ravnir (site assistant)

The floating assistant on every page answers questions about Ravnir, typed or spoken.

- **Server answers (any language):** with `ask_remote: true` in site.json, the page sends the question (and the last few turns) to
  `/api/ask`, a Vercel Python function (`api/ask.py`, standard library only). It asks xAI's Grok with a system prompt that allows only
  questions about Ravnir and only the facts in `api/ask_kb.json`, which the site build writes from the same verified text as the pages
  (a test fails if the file is stale). Set these in the Vercel project (Settings, Environment Variables), never in the repository:
  `XAI_API_KEY` (required) and optionally `XAI_MODEL` (default `grok-4`; use a model your xAI account offers) and
  `ASK_ALLOWED_ORIGINS` (extra origins, comma-separated, e.g. `https://ravnir.org`).
- **Guards:** same-origin POST with JSON only, 8 KB bodies, 500-character questions, 6 history turns, rate limits per address
  (8 a minute, 80 a day) and per instance (600 an hour), no logging of questions, answers returned as plain text and inserted as text.
  For a hard limit add a Vercel Firewall rate-limit rule on `/api/ask`.
- **Built-in answers:** without the key (the function answers 503) or when it fails, the page answers from `ask-kb.js` in English
  and Arabic, with no request at all.
- **Voice:** the browser's own speech recognition and synthesis; the panel says the browser's speech service may process the audio.
  The `Permissions-Policy` header allows the microphone for this site only (`microphone=(self)`), and the CSP allows `connect-src 'self'`.

Motion stops under `prefers-reduced-motion`: the intro is a still card, no autoplay (the film shows its controls), no tilt.

## Demo film

1. `E2E_SCRIPT=$PWD/apps/web/e2e/demo.record.mjs E2E_SHOTS=out bash scripts/e2e_web.sh` starts a real stack (API, engine runner,
   console) and drives a full case on synthetic evidence. It writes the screen recording, the tour screenshots (without the
   recording pointer) and `marks.json` (when each step starts). After the film's last chapter it opens the dashboard again, now
   computed from the case it just worked; that frame is tour step 1 (`tour/01-dashboard.jpg`), so the tour does not open on an
   empty dashboard.
2. `python3 scripts/demo_film.py out master.mp4` cuts the recording into chapters, speeds long waits up (at most 4x), places the
   screen in a 3D camera move, and adds a caption per chapter, the title card and the end card. It adds nothing to the product
   frames.
3. Encode for the site: `ffmpeg -i master.mp4 -c:v libx264 -crf 27 -preset slow -pix_fmt yuv420p -movflags +faststart -an
   site/assets/media/demo.mp4` and `-c:v libvpx-vp9 -crf 40 -b:v 0 -an site/assets/media/demo.webm`.

## Promotional film and stills

`python3 scripts/promo_ad.py [name ...]` (Pillow, NumPy, fontTools and ffmpeg; about a minute per film) renders the short films
listed in `ADS`, 1280x720, as `site/assets/media/<name>.mp4`, `<name>.webm` and `<name>-poster.jpg`:

The site shows one film, `ad` ("Ravnir in 30 seconds", 29 s: evidence intake, detections, findings, two-person response, signed
report; it also writes the `ad-*.jpg` scene stills). `ADS` can hold more films for other uses.

Every scene is a real tour screenshot of the console on synthetic evidence; only titles, motion and the end card are added, and every
title restates a verified claim. To change a film, edit its entry in `ADS` (intro lines, scenes, poster scene) and run the script with
its name. The site lists the films in `FILMS` in `scripts/build_site.py`.

The site's film is `brand` (34 s: two 15-second live-action parts and a 4-second end card, assembled by `scripts/brand_film.py`): a dramatised night on a breach with AI-generated actors, made with Canva's video
generator and converted with ffmpeg to `brand.mp4`, `brand.webm` and `brand-poster.jpg`. Its lightbox says it is a dramatisation and
points to the live demo for real screens. It makes no claim beyond hashing on intake, findings linked to evidence and signed reports.

Site structure, modelled on a large vendor's site: the home page gives the overview and each pillar leads to its own page.
`investigation.html` (evidence, integrity, analysis, detections, findings, timeline, report, platform and every capability) and
`response.html` (hunting, two-person response, audit controls) use one product-page layout: title bar, two start cards (free trial,
live demo), a visual, an announcement, an intro, sections with screens, a feature list and a closing section. Every inner page has a
sticky title bar whose menu lists the page's sections, built from its `h2` headings.

The home page follows the order of Splunk's: hero, the film card, three pillars with 3D icons and outline buttons, a large gradient
statement, feature sections (accent bar, heading, screen, text, outline button), the live demo, the toolchain, platform, figures,
capabilities, pricing, news, reviews, and the limits in a glass card.

On the home page the film sits directly under the hero buttons (`#films`, "Videos" in the footer): one large card with the play
button at its lower left. It opens one `<dialog>` lightbox that loads the film (WebM where supported, else MP4). There is no
scene strip and no Ask Ravnir announcement band; the floating Ask button stays. The pricing page shows the film too. No banner sits above the header: the draft notice is on each legal page, and the launch offer is on the pricing page and the price cards. The live demo
has its own page, `demo.html` ("Live demo" in the menu): the full demo recording and every tour step with its screenshot.

Where `site/assets/media/3d/<name>.jpg` exists (vault, shield, chain, server, search, restore: 3D renders in the brand colours, no text, made with Higgsfield), the card shows it, blended into the card with a gentle float; otherwise icons on the cards and the capabilities list are illustrative 64x64 SVGs (`ART` in `scripts/build_site.py`): a white line drawing
over one shape filled with the flare gradient (`#rv-fill`). They are decorative (`aria-hidden`).

```
python3 scripts/build_site.py                                              # preview build, with a "Preview build" banner
python3 scripts/build_site.py --release --release-manifest release.json    # publishable build
```

## Claims are tied to the launch ledger

Every feature statement lives in `site/claims.json` and names a row of `docs/LAUNCH_PROGRAM.md`. The build fails when any of these
is true:

- the row does not exist;
- the key matches more than one row;
- the row's status is not **V** (implemented and verified by tests that ran).

The **Current limits** page is generated from every row that is not V. When a capability is downgraded in the ledger, the next
build either refuses or moves it to the limits page. The ledger is an internal document, so `site/limits_public.json` gives rows
customer wording (no phase numbers, owner tasks, repository paths or commit ids) and hides the rows about our own business (the
website and the customer portal), never a product capability. Each key must match exactly one row that is not V, and the build
refuses to publish a row that still contains an internal marker. Copy outside `claims.json` (hero, security,
pricing) is kept to statements that are also V in the ledger, and it is reviewed with the same rule.

## Release gate

`--release` refuses to build when any of these is true:

- a value in `site/site.json` is still a `[placeholder]`: company, sales and support addresses;
- `legal_reviewed` is false;
- there is no release manifest;
- a download has no `https://` URL or no SHA-256.

Legal pages (`site/legal/privacy.html`, `terms.html`, `eula.html`) are drafts written from how the product works; see
docs/LEGAL_REVIEW.md. Each page shows a visible "Draft, requires legal review" notice until `legal_reviewed` is true. `{{token}}`
values in them come from `site/site.json`. The release gate refuses a token that site.json does not define, and any value that is
still a `[placeholder]`.

A preview build never publishes a `[placeholder]` either: the footer shows the product name, and where an address is still a
placeholder the page says it is published with the first release instead of showing a broken `mailto:` link.

The download page shows files only from a release manifest. Without one, it says there is no public release. It never shows a
placeholder link.

## Pricing

`pricing_mode` is `public`: prices per examiner per month from `site/site.json`, with a monthly/annual switch. A
`launch_discount_percent` (integer, 0 to 90) shows the list price struck through and the launch price; `trial_days` sets the free
trial (14). The build refuses a discount outside that range, a non-positive price, or an annual price above the monthly one.
Online checkout is not open: "Buy" leads to the contact page with the plan filled in. `contact` mode (no prices) is still supported.

The switch is one `role="switch"` button ("Annual billing", on by default) drawn as two segments with a sliding thumb. Each card shows
the yearly saving of annual billing, computed from the launch prices. The comparison table on the pricing page is generated from
`PLAN_FEATURES`, so the table and the cards cannot disagree; a test checks every listed feature appears in it.

Current proposal (list, monthly / annual billing, per examiner per month; launch price at 40% off in brackets): Individual 59 / 49
(35 / 29), Professional 119 / 99 (71 / 59), Team 107 / 89 (64 / 53), Enterprise on request.

## Hosting

The site is hosted on Vercel, connected to the GitHub repository. `vercel.json` at the repository root does three things:

- builds with `python3 scripts/build_site.py --out dist/site`, so every deploy runs the claim check;
- serves `dist/site`;
- sets these response headers, because a `<meta>` policy cannot set them:

- `Content-Security-Policy` (the same policy as the pages, plus `frame-ancestors 'none'`)
- `X-Content-Type-Options: nosniff`
- `Referrer-Policy: same-origin` (no referrer to any other site)
- `Strict-Transport-Security`
- `Permissions-Policy`, `Cross-Origin-Opener-Policy`, `X-Frame-Options: DENY`

A Vercel deployment is a **preview** build (with the preview notice). A release build needs `--release`, and therefore the company
details, reviewed legal texts and a release manifest. The domain comes later; the owner connects it in Vercel.

## Tests

`tests/unit/test_site.py` covers:

- the real claims all map to V rows;
- an unverified, missing or ambiguous row is refused;
- an unknown ledger status is refused;
- HTML is escaped;
- pages make no remote references, and the only scripts are `site.js` and `intro.js` loaded from files (no inline code);
- the release gate;
- launch prices are computed from the list price, and invalid prices or discounts are refused;
- the intro uses no storage, cookies or network.

The pages were also loaded in Chromium: no non-local requests, no console errors; the intro played on a direct visit and not after\ninternal navigation, and the demo film was playing once on screen.
