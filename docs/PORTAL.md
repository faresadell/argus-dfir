# Customer portal (vendor side)

`services/portal/argus_portal` is the **Ravnir Portal**: the website where a customer creates an account, activates it by email,
downloads the installers and gets a 14-day trial licence. It also has an admin dashboard for the vendor. Like billing
(docs/BILLING.md), it runs **at the vendor**. It is never part of a customer installation, and an installed Ravnir never contacts it:
the licence is still an offline document (docs/LICENSING.md).

Stack: Python, Starlette and SQLite, reusing `argus_core` for passwords (Argon2id), authenticator codes (TOTP) and licence signing.
There is no third-party auth or database service, so no customer data leaves the vendor's server except the emails it sends.

## What a customer does

0. **Email first** at `/start` (also what `/login` shows): the visitor enters the email, then sees a password step for *every* address, with a "Create your account" button that carries the email to `/signup`. The page is identical whether or not an account exists, so there is no account enumeration (tested).
1. **Create an account** at `/signup` with name, work email, company, country, a password (12+ characters) and acceptance of the terms.
   An optional box asks for product news.
2. **Activate it.** The portal emails a link that works once and expires in 24 hours. Opening it shows an *Activate my account* button;
   the account is activated only when that button is pressed (a POST). Mail scanners that prefetch links cannot activate accounts.
3. **The portal** (`/portal`) then shows three cards:
   - the downloads from the release manifest, each with its SHA-256;
   - *Start my 14-day trial*: one self-service trial per account, signed at once and also announced by email;
   - once a subscription is paid, the paid licence (see *Paid licences* below) replaces the trial card, with a download button;
   - how to load the licence in the console (Administration → Licence).
4. **Account** (`/account`): change the password (this signs out every other session).
5. **Write a review** (`/portal/review`): a name to show, optional role and organisation, 1 to 5 stars, 20 to 600 characters, and a
   confirmation that the customer wrote it and agrees to its publication. One review per account; editing it sends it back for approval.

Forgot password (`/forgot`): an emailed link that works once and expires in 1 hour. Using it ends every session of the account.

## What the admin does

`/admin`: an overview with counts and the newest customers, then pages for customers (search), trials and the audit log. On a
customer the admin can:

- **disable** the account, which also ends its sessions;
- **enable** it again;
- **resend** the activation email;
- **issue another trial licence**, which needs a written reason.

`/admin/reviews` lists every review; *Publish* or *Do not publish* (audited). `/reviews.json` serves published reviews only (name, role,
organisation, stars, text; never an email address), and `scripts/pull_reviews.py` copies them into the website.

Every action is recorded in the audit log, with who did it and from which address. Admin accounts are made only on the server
(`create-admin`) and sign in with a password **and** an authenticator code.

## Security model

| Area | Rule |
|---|---|
| Passwords | Argon2id, 64 MiB, t=3 (`argus_core.passwords`). Unknown emails spend the same hashing time, so timing gives nothing away. |
| Enumeration | Sign-up, resend and forgot-password answer identically whether or not the address has an account. A sign-up with a used address sends that address an "you already have an account" email instead. |
| Email links | Random 256-bit tokens, stored only as SHA-256. Single use, with a time limit. A new link cancels older ones. |
| Sessions | Random tokens, stored hashed. Cookies are HttpOnly and SameSite=Lax; over HTTPS they are `Secure` with the `__Host-` prefix. Sessions last 12 h (admins 8 h) and end on sign-out, password change, password reset or disable. |
| CSRF | Signed-in forms carry a per-session token. Sign-in and sign-up forms need a same-origin `Origin` or `Referer`; a POST with neither is refused. |
| Rate limits | Per IP and per email, for sign-up, sign-in, resend, reset and password change. They are in memory and per process: run one worker, or put a shared limiter in front. |
| Admin | Password plus TOTP. A code is accepted once (no replay). The TOTP secret is stored encrypted (AES-256-GCM, `ARGUS_PORTAL_MFA_KEY_FILE`). |
| Audit | Append-only: database triggers refuse UPDATE and DELETE on the audit table. |
| Headers | `default-src 'none'` CSP (no scripts at all), `frame-ancestors 'none'`, nosniff, `no-store`, HSTS over HTTPS. |
| Trial key | The portal holds a **trial-only** key: its id starts with `trial-`, and the product refuses any licence signed with such a key unless its plan is `trial` (`licensing.TRIAL_KEY_PREFIX`). If the portal server is compromised, the key still cannot grant a paid plan. Paid licences stay with billing and the owner's key. |
| Files | The database is created 0600. Secret files must be 0600 and are refused otherwise. Secrets are never read from variables or arguments, and never logged. |

## Deploying

The portal needs a server that keeps running, with HTTPS in front of it, for example a small VPS with Docker and Caddy or nginx, at
an address such as `https://portal.ravnir.org`. Vercel hosts only the static website; the portal is not a Vercel function, because it
keeps a SQLite database.

1. **Trial key**, made once on the owner's machine, outside any git checkout:

   ```sh
   python3 scripts/license_issue.py keygen --key-id trial-2027 --out ~/ravnir-portal/trial.pem
   ```

   Copy `trial.pem` and a file holding its passphrase (`chmod 600`) to the server. Then add the **public key line** to
   `packages/core/argus_core/license_keys.txt` of the release build; `python -m argus_portal trial-public-key` prints it. Until a
   release carries that line, installed copies reject the portal's trial licences.
2. **MFA key**: `python3 -c "import os; print(os.urandom(32).hex())" > mfa.key && chmod 600 mfa.key`.
3. **Email**: **Resend** over its HTTPS API (`ARGUS_PORTAL_MAIL=resend`, key in a 0600 file named by `ARGUS_PORTAL_RESEND_KEY_FILE`), or any SMTP
   provider (Postmark, Amazon SES, Mailgun...) with `ARGUS_PORTAL_MAIL=smtp`. Messages use one branded template (`emails.py`) with a plain-text
   twin, no remote images and no tracking. The sending domain needs SPF, DKIM and DMARC records, or the activation emails will land in spam.
4. **Configuration**, all in the environment (full list in `config.py`):

   ```sh
   ARGUS_PORTAL_DB=/var/lib/portal/portal.db
   ARGUS_PORTAL_BASE_URL=https://portal.ravnir.org
   ARGUS_PORTAL_SITE_URL=https://ravnir.org
   ARGUS_PORTAL_TRIAL_KEY_FILE=/run/secrets/trial.pem
   ARGUS_PORTAL_TRIAL_KEY_PASSPHRASE_FILE=/run/secrets/trial.pass
   ARGUS_PORTAL_TRIAL_KEY_ID=trial-2027
   ARGUS_PORTAL_MFA_KEY_FILE=/run/secrets/mfa.key
   ARGUS_PORTAL_MAIL=smtp
   ARGUS_PORTAL_MAIL_FROM=no-reply@ravnir.org
   ARGUS_PORTAL_SMTP_HOST=smtp.example-provider.com
   ARGUS_PORTAL_SMTP_PORT=587
   ARGUS_PORTAL_SMTP_USER=...
   ARGUS_PORTAL_SMTP_PASSWORD_FILE=/run/secrets/smtp.pass
   ARGUS_PORTAL_RELEASE_MANIFEST=/etc/ravnir/release.json      # optional, until the first public build
   ARGUS_PORTAL_TRUSTED_PROXIES=172.18.0.1                      # the reverse proxy's address, so rate limits see real client IPs
   ```

   The portal refuses to start on plain HTTP (only `http://localhost` with `ARGUS_PORTAL_INSECURE_COOKIES=1` for development), with
   a key id that does not start with `trial-`, with an unencrypted key, or with secret files others can read.
5. **Run it**: `docker build -f deploy/docker/Dockerfile.portal -t ravnir-portal .` and run the image with `/var/lib/portal` on a
   volume and the secret files mounted read-only, or `python -m argus_portal serve` with `PYTHONPATH` set to
   `packages/core:services/portal`.
6. **First admin**: `python -m argus_portal create-admin --email you@ravnir.org --name "Your Name"`. It asks for a password and prints
   the authenticator secret **once**; add it to an authenticator app straight away.
7. **Website**: set `"portal_url": "https://portal.ravnir.org"` in `site/site.json`. The free-trial page then sends visitors to the
   portal's sign-up, and the header gets a *Sign in* link. With `portal_url` empty, the trial page asks for a licence by email.
8. **Back up** `/var/lib/portal/portal.db` (SQLite in WAL mode; use `sqlite3 portal.db ".backup out.db"`).

The release manifest is JSON: `{"files": [{"name": "ravnir-1.0-linux-x64.tar.gz", "platform": "Linux x64", "url": "https://...",
"sha256": "..."}]}`. URLs must be https. The portal records the download and redirects to the URL; it does not serve the files.

## Development

```sh
ARGUS_PORTAL_MAIL=outbox:/tmp/outbox ...   # emails are written as .eml files instead of sent
python3 -I -m unittest discover -s tests/portal -p "test_portal.py"
```

The tests cover sign-up and activation, enumeration, CSRF and Origin checks, rate limits, the trial licence and its key, password reset,
downloads, the admin's second factor and code replay, admin actions and their audit, the append-only audit log, and configuration
refusals. The flows were also run in a browser against a real server (customer: sign-up → email link → activate → trial → licence
download; admin: password + code → dashboard → disable/enable → trials → audit).

## Not done yet

- The portal never signs a paid licence and never talks to Paddle. Paid licences come from the billing ledger (see below).

## Paid licences ("My licence")

`python -m argus_portal import-licences --billing-db /path/billing.db --keys vendor_public_keys.txt` copies licences issued by the
billing service into the customer's portal account and emails them once. Run it every few minutes from cron or a systemd timer on the
host that can read the ledger (or on a copy of it). It is idempotent.

- The ledger is opened **read-only**. The key file holds only **public** keys (`<key_id> <base64>`): the portal cannot sign anything.
- Every document is verified before it is stored; a bad signature, a row whose id does not match the signed document, or a licence signed
  by a `trial-` key is **rejected** and reported (exit code 1).
- The customer is found from `custom_data.portal_account` of the Paddle checkout (the portal account id). A licence with no known account
  is **not stored**; it is listed as *unmatched* so an operator assigns it knowingly (the document is still in the billing ledger).
- The owner must make the checkout pass `custom_data: {"portal_account": "<account id>", "argus_customer": "<company>"}`. This is not built
  yet: there is no checkout on the site, so until it is, paid licences are delivered by hand as before (`python -m argus_billing licence`).
- The customer sees the newest valid licence on `/portal` with a download button and loads the file in the console (Licence, Choose licence file).
- Tests: `tests/portal` `PaidLicences` (match, once only, owner-only download, unknown account, forged/foreign signature, trial key refused,
  real billing ledger read read-only).
- No self-service account deletion: the admin disables accounts, and deletion requests go through support (privacy notice).
- Rate limits are per process.
- Email templates are English only.

## Checkout (Paddle) and the launch offer

`/portal/buy?plan=individual|professional|team&cycle=monthly|annual` is the only page that talks to Paddle. It needs a signed-in, activated
account, because the Paddle checkout carries `custom_data: {portal_account, argus_customer}`; Paddle copies it to the subscription, and
billing uses it to issue the licence (docs/BILLING.md) and to find the account (`import-licences`, above).

- Settings: `ARGUS_PORTAL_CHECKOUT` points to a JSON file of **public** values (`checkout.py`): `environment` (`sandbox`/`production`),
  the client-side token (`test_…`/`live_…`; an API key is refused, and the token prefix must match the environment), the six `pri_` price ids,
  optional `dsc_` discount ids for monthly and annual, and `offer_ends`. Without the file the page answers "Online purchase is not open yet".
- The browser code is `static/checkout.js` (no inline script). It opens Paddle's overlay and never creates a licence. Team asks for 1 to 10
  examiners (the quantity). The discount id is sent only until `offer_ends`.
- After sign-in the visitor returns to the buy page; the return address must match one fixed pattern (no open redirect).
- This page alone relaxes the CSP (`CHECKOUT_CSP`: scripts from `cdn.paddle.com`, frames from Paddle's checkout hosts, inline styles). Every other
  page keeps `default-src 'none'`. **The exact hosts are not listed in Paddle's public docs that I could read. They are unverified until the
  first sandbox checkout is opened from the real portal domain; if the overlay does not open, the browser console names the blocked host.**
- `custom_data` is set in the browser, so a customer could put another account id in it. The only effect is that the licence they paid for
  appears in that other account; no entitlement or price depends on it.
- Live accounts: Paddle opens checkout only on approved domains. Submit the portal's domain under Paddle, Settings, Website approval, and
  finish business verification before the first live sale. In sandbox every domain is accepted.
- Tests: `tests/portal` `Checkout`.

### Launch offer
`site/site.json`: `launch_discount_percent` (40) and `launch_offer_ends` (a fixed date, never restarted). The pricing page shows the offer
with the end date and a day count; after the date the page hides it and shows list prices, and the build drops the discount. In Paddle the
discount is two **Discounts** (Catalog): monthly, restricted to the three monthly prices, recurring for 12 billing periods; annual, restricted to
the three annual prices, recurring for 1 billing period; both with the same expiry date. List prices must be 60/50, 120/100 and 110/90 so that
40% is exact to the cent and the site shows exactly what Paddle charges.


The live checkout settings (price and discount ids, offer end 2027-02-01) are in `deploy/paddle/checkout.live.json`, including the public `live_` client-side token.


## Plans and downloads (portal pages)

`/portal` shows the free trial, Individual, Professional, Team (per examiner) and Enterprise cards with the list prices from `site/site.json`, the signed-in customer's current plan or trial, and the launch offer only while it is valid. Subscribe buttons go to `/portal/buy` once the checkout settings exist; until then the card says "Ask us for a licence". `/portal/downloads` groups the release-manifest files by platform with each file's SHA-256 and a verify command. With no manifest it says the first public build is being prepared; it never invents a file.

## My dashboard and the user menu
`/portal` is the dashboard: "Welcome, <first name>", Profile details (username = email, name, company, country), Resources (downloads, support@ravnir.org, review), then plan, download and activation steps. The nav shows the signed-in name as a menu (`<details>`, no JavaScript): My dashboard, Free trial and downloads, Account and password, Log out. Even the free trial needs an account: the trial licence is issued only after the email is activated.
Website images of console screens carry a caption taken from the same text as the live demo page (`caption()` in `scripts/build_site.py`), so a caption never claims more than the demo does.

## Emails

Same palette and logo as the website (night background, panel card, flare button; plain-text twin; the logo is a static file on ravnir.org, no tracking, no scripts). Messages: activation, welcome (sent after activation), password reset, password changed (sent after a change or a reset), account-exists notice, trial licence ready. Receipts and invoices for paid plans are sent by Paddle (the merchant of record), not by the portal.

## Downloads, plans and buying (Splunk-style flow)

- Downloads: a "Get started" band, the licence card (or a "Start my 14-day trial" button), then one tab per operating system (Windows,
  macOS, Linux) listing every package with its platform and SHA-256. The tabs are radio inputs and CSS, so the page keeps its no-script CSP.
  The website's download page sends visitors to `/start?next=/portal/downloads` ("Sign in to download").
- Plan cards use the same wording as the website pricing page; while the launch offer runs they show the struck list price and the
  offer price (40% off the first year), and the list price only once it ends.
- Buy page: an order summary (plan, billing, list price, launch offer, what is paid today, price from the second year) next to the payment
  card. If Paddle cannot start, the customer sees one calm notice after pressing the button and the reason goes to the browser console.
