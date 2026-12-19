"""Portal HTTP application (Starlette). See docs/PORTAL.md for the flows and the security model.

- Email links (activation, password reset) open a page with a button; the token is spent only by the POST, so mail scanners that
  prefetch links cannot activate an account or burn a reset link.
- No account enumeration: sign-up, resend and forgot-password answer the same whether or not the address has an account.
- Every state-changing request needs either the session's CSRF token (signed-in pages) or a same-origin Origin/Referer (sign-in and
  sign-up forms). Sessions are random tokens stored hashed; cookies are HttpOnly, SameSite=Lax and Secure (__Host- prefix) over HTTPS.
- Admins sign in with a password AND an authenticator code; every admin action is in the append-only audit log."""
from __future__ import annotations

import collections
import hmac
import logging
import re
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import quote, urlsplit

from argus_core import mfa
from argus_core.errors import ValidationError
from argus_core.passwords import Argon2idHasher, PasswordPolicy
from starlette.applications import Starlette
from starlette.concurrency import run_in_threadpool
from starlette.middleware import Middleware
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import HTMLResponse, RedirectResponse, Response
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles

from . import views as V
from . import emails as EM
from .mail import build_message
from . import checkout as CK
from .store import Store, iso

log = logging.getLogger("argus.portal")
STATIC = Path(__file__).with_name("static")
EMAIL = re.compile(r"^[^@\s<>\"']{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,24}$")
# After signing in, only the buy page may be the destination: a fixed path and a plain query, never an arbitrary URL (no open redirect).
NEXT_OK = re.compile(r"^(/portal/buy\?plan=[a-z]{1,16}&cycle=[a-z]{1,16}|/portal/downloads)$")
MAX_FORM = 16 * 1024
VERIFY_TTL, RESET_TTL = timedelta(hours=24), timedelta(hours=1)
# Only the buy page loads anything from Paddle, and only what Paddle.js needs. Every other page keeps the strict policy above.
# (Verified against Paddle's own sandbox before the first real sale: see docs/PORTAL.md, "Checkout".)
CHECKOUT_CSP = ("default-src 'none'; script-src 'self' https://cdn.paddle.com; style-src 'self' 'unsafe-inline'; "
                "img-src 'self' data: https://*.paddle.com; font-src https://*.paddle.com; "
                "frame-src https://buy.paddle.com https://sandbox-buy.paddle.com; "
                "connect-src 'self' https://*.paddle.com; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
SESSION_TTL, ADMIN_SESSION_TTL = timedelta(hours=12), timedelta(hours=8)


class Limiter:
    """In-memory sliding window per (bucket, key). Per process; put a shared limiter in front when running several workers."""

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._hits: dict = collections.defaultdict(collections.deque)
        self._lock, self._clock = threading.Lock(), clock

    def hit(self, bucket: str, key: str, limit: int, window: float) -> bool:
        now = self._clock()
        with self._lock:
            if len(self._hits) > 50000:
                self._hits.clear()
            q = self._hits[(bucket, key)]
            while q and now - q[0] >= window:
                q.popleft()
            if len(q) >= limit:
                return False
            q.append(now)
            return True


@dataclass
class Portal:
    store: Store
    mailer: object
    issuer: object
    mfa_box: object | None
    base_url: str
    site_url: str = ""
    sender: str = "no-reply@example.invalid"
    sender_name: str = "Ravnir"
    secure_cookies: bool = True
    files: list = field(default_factory=list)
    checkout: object | None = None           # checkout.Checkout, or None while Paddle is not set up
    hasher: Argon2idHasher = field(default_factory=Argon2idHasher)
    policy: PasswordPolicy = field(default_factory=PasswordPolicy)
    limiter: Limiter = field(default_factory=Limiter)
    wall: Callable[[], float] = time.time

    @property
    def cookie(self) -> str:
        return "__Host-ravnir_portal" if self.secure_cookies else "ravnir_portal"

    def site(self, path: str) -> str:
        return f"{self.site_url.rstrip('/')}/{path}" if self.site_url else ""


def _ip(request: Request) -> str:
    return request.client.host if request.client else ""


def _norm_email(v: str) -> str:
    return (v or "").strip().lower()


async def _form(request: Request) -> dict:
    declared = request.headers.get("content-length")
    if declared and (not declared.isdigit() or int(declared) > MAX_FORM):
        raise ValidationError("form too large")
    body = b""
    async for chunk in request.stream():
        body += chunk
        if len(body) > MAX_FORM:
            raise ValidationError("form too large")
    from urllib.parse import parse_qs
    parsed = parse_qs(body.decode("utf-8", "replace"), keep_blank_values=True, max_num_fields=40)
    return {k: v[0] for k, v in parsed.items()}


def create_app(p: Portal) -> Starlette:
    S = p.store
    origin = "{0.scheme}://{0.netloc}".format(urlsplit(p.base_url))

    def html(body: str, title: str, request: Request, *, status: int = 200, user=None, csrf: str = "", wide=False) -> HTMLResponse:
        return HTMLResponse(V.page(title, body, user=user, csrf=csrf, site_url=p.site_url, wide=wide), status_code=status)

    def current(request: Request) -> dict | None:
        return S.session(request.cookies.get(p.cookie, ""))

    def same_origin(request: Request) -> bool:
        o = request.headers.get("origin")
        if o:
            return o == origin
        r = request.headers.get("referer")
        if r:
            u = urlsplit(r)
            return f"{u.scheme}://{u.netloc}" == origin
        return False      # browsers send Origin on POST; a request with neither is not from our forms

    def csrf_ok(sess: dict, form: dict) -> bool:
        return hmac.compare_digest(str(form.get("csrf", "")), sess["csrf"])

    def send(to: str, subject: str, text: str, html_body: str) -> None:
        try:
            p.mailer.send(build_message(sender=p.sender, sender_name=p.sender_name, to=to, subject=subject, text=text, html=html_body))
        except Exception as ex:  # noqa: BLE001 - the user sees a neutral page either way; the operator sees the failure
            log.error("mail to %s failed: %s", to, type(ex).__name__)

    def mail_link(kind: str, email: str, token: str, name: str = "") -> None:
        if kind == "verify":
            m = EM.verify(f"{p.base_url}/verify?token={token}", name)
        elif kind == "reset":
            m = EM.reset(f"{p.base_url}/reset?token={token}")
        elif kind == "exists":
            m = EM.exists(f"{p.base_url}/login", f"{p.base_url}/forgot")
        else:
            return
        send(email, m["subject"], m["text"], m["html"])

    def start_session(account: dict, request: Request, to: str = "/portal") -> Response:
        tok, _ = S.create_session(account["id"], ADMIN_SESSION_TTL if account["role"] == "admin" else SESSION_TTL)
        S.touch_login(account["id"])
        S.audit(account["email"], "sign_in", account["id"], "", _ip(request))
        r = RedirectResponse(to, status_code=303)
        r.set_cookie(p.cookie, tok, httponly=True, secure=p.secure_cookies, samesite="lax", path="/",
                     max_age=int((ADMIN_SESSION_TTL if account["role"] == "admin" else SESSION_TTL).total_seconds()))
        return r

    # ---- public --------------------------------------------------------------------------------------------------------------------
    async def home(request: Request):
        return RedirectResponse("/portal" if current(request) else "/start", status_code=303)

    async def start(request: Request):
        """Email first, like the big vendors, but the second step is the same page for every address: no account enumeration."""
        if request.method != "POST":
            nx = request.query_params.get("next", "")
            return html(V.start(nxt=nx if NEXT_OK.match(nx) else ""), "Sign in", request)
        if not same_origin(request):
            return Response("cross-origin form refused", status_code=403)
        f = await _form(request)
        nxt = f.get("next", "") if NEXT_OK.match(f.get("next", "")) else ""
        email = _norm_email(f.get("email", ""))
        if not p.limiter.hit("start", _ip(request), 60, 900):
            return html(V.start(email, "Too many attempts. Wait 15 minutes and try again.", nxt), "Sign in", request, status=429)
        if not EMAIL.match(email) or len(email) > 254:
            return html(V.start(email, "Enter a valid email address.", nxt), "Sign in", request, status=400)
        return html(V.login(email=email, nxt=nxt, locked=True), "Enter your password", request)

    async def signup(request: Request):
        terms, privacy = p.site("legal/terms.html"), p.site("legal/privacy.html")
        if request.method != "POST":
            pre = _norm_email(request.query_params.get("email", ""))
            pre = pre if EMAIL.match(pre) and len(pre) <= 254 else ""
            return html(V.signup({"email": pre}, terms_url=terms, privacy_url=privacy), "Create your account", request, wide=True)
        if not same_origin(request):
            return Response("cross-origin form refused", status_code=403)
        f = await _form(request)
        form = {k: (f.get(k) or "").strip() for k in ("name", "email", "company", "country")}
        form["marketing"] = f.get("marketing") == "1"
        email = _norm_email(form["email"])
        err = ""
        if not (1 <= len(form["name"]) <= 120):
            err = "Enter your full name."
        elif not EMAIL.match(email) or len(email) > 254:
            err = "Enter a valid email address."
        elif not (1 <= len(form["company"]) <= 160):
            err = "Enter your company or organisation."
        elif form["country"] not in V.COUNTRIES:
            err = "Choose your country."
        elif f.get("password", "") != f.get("password2", ""):
            err = "The passwords do not match."
        elif f.get("terms") != "1":
            err = "Accept the terms to continue."
        if not err:
            try:
                pw = p.policy.check(f.get("password", ""), email.split("@")[0])
            except ValidationError as ex:
                err = str(ex).capitalize() + "."
        if err:
            return html(V.signup(form, err, terms, privacy), "Create your account", request, status=400, wide=True)
        if not p.limiter.hit("signup", _ip(request), 5, 3600):
            return html(V.signup(form, "Too many sign-ups from your network. Try again in an hour.", terms, privacy),
                        "Create your account", request, status=429, wide=True)
        existing = S.account_by_email(email)
        if existing:
            if p.limiter.hit("exists-mail", email, 2, 3600):
                await run_in_threadpool(mail_link, "exists", email, "")
        else:
            h = await run_in_threadpool(p.hasher.hash, pw)
            aid = S.create_account(email=email, name=form["name"], company=form["company"], country=form["country"], password_hash=h,
                                   marketing=form["marketing"])
            S.audit(email, "sign_up", aid, f'{form["company"]}, {form["country"]}', _ip(request))
            tok = S.issue_email_token(aid, "verify", VERIFY_TTL)
            await run_in_threadpool(mail_link, "verify", email, tok, form["name"])
        return html(V.check_email(email), "Check your email", request)

    async def verify(request: Request):
        if request.method != "POST":
            tok = request.query_params.get("token", "")
            body = (f'<form class="card center" method="post" action="/verify"><h1>Activate your account</h1>'
                    f'<p>One click and your account is ready.</p><input type="hidden" name="token" value="{V.e(tok)}">'
                    f'<button class="btn" type="submit">Activate my account</button></form>')
            return html(body, "Activate your account", request)
        if not same_origin(request):
            return Response("cross-origin form refused", status_code=403)
        f = await _form(request)
        aid = S.consume_email_token(f.get("token", ""), "verify")
        acc = S.account(aid) if aid else None
        if not acc or acc["disabled_at"]:
            return html(V.link_invalid("activation"), "Link not valid", request, status=400)
        S.mark_verified(aid)
        S.audit(acc["email"], "activated", aid, "", _ip(request))
        if acc["role"] != "admin":
            m = EM.welcome(p.base_url, acc.get("name") or "")
            await run_in_threadpool(send, acc["email"], m["subject"], m["text"], m["html"])
        if acc["role"] == "admin":
            return RedirectResponse("/login?activated=1", status_code=303)   # admins still need their second factor
        return start_session(S.account(aid), request, "/portal?welcome=1")

    async def resend(request: Request):
        if request.method != "POST":
            return html(V.simple_email_form("Send the activation link again", "/resend", "Enter the email you signed up with.",
                                            "Send link"), "Resend activation", request)
        if not same_origin(request):
            return Response("cross-origin form refused", status_code=403)
        email = _norm_email((await _form(request)).get("email", ""))
        acc = S.account_by_email(email) if EMAIL.match(email) else None
        if acc and not acc["verified_at"] and not acc["disabled_at"] and p.limiter.hit("resend", email, 3, 3600) \
                and p.limiter.hit("resend-ip", _ip(request), 10, 3600):
            await run_in_threadpool(mail_link, "verify", email, S.issue_email_token(acc["id"], "verify", VERIFY_TTL))
        return html(V.check_email(email), "Check your email", request)

    async def login(request: Request):
        if request.method != "POST":
            q = request.query_params
            info = ("Your password is changed. Sign in with the new one." if q.get("reset") else
                    "Your account is active. Sign in." if q.get("activated") else "")
            nx = q.get("next", "")
            nx = nx if NEXT_OK.match(nx) else ""
            if not info:
                return html(V.start(nxt=nx), "Sign in", request)       # email first; /login keeps the full form for errors and notices
            return html(V.login(info=info, nxt=nx), "Sign in", request)
        if not same_origin(request):
            return Response("cross-origin form refused", status_code=403)
        f = await _form(request)
        nxt = f.get("next", "") if NEXT_OK.match(f.get("next", "")) else ""
        email, pw, otp = _norm_email(f.get("email", "")), f.get("password", ""), (f.get("otp") or "").strip()
        if not p.limiter.hit("login-ip", _ip(request), 30, 900) or not p.limiter.hit("login-email", email, 10, 900):
            return html(V.login("Too many attempts. Wait 15 minutes and try again.", email=email), "Sign in", request, status=429)
        acc = S.account_by_email(email) if EMAIL.match(email) else None
        fail = V.login("Sign-in failed. Check your email and password.", email=email)
        if not acc:
            await run_in_threadpool(p.hasher.verify_dummy, pw)
            return html(fail, "Sign in", request, status=401)
        ok = await run_in_threadpool(p.hasher.verify, pw, acc["password_hash"])
        if not ok or acc["disabled_at"]:
            S.audit(email, "sign_in_failed", acc["id"], "disabled" if ok else "password", _ip(request))
            return html(fail, "Sign in", request, status=401)
        if not acc["verified_at"]:
            if p.limiter.hit("resend", email, 3, 3600):
                await run_in_threadpool(mail_link, "verify", email, S.issue_email_token(acc["id"], "verify", VERIFY_TTL))
            return html(V.login("Activate your account first: we have emailed you a new activation link.", email=email),
                        "Sign in", request, status=403)
        if acc["role"] == "admin":
            sealed, last = S.totp(acc["id"])
            if not sealed or p.mfa_box is None:
                return html(V.login("This admin account has no second factor configured. Run create-admin again on the server.",
                                    email=email), "Sign in", request, status=403)
            if not otp:
                return html(V.login(info="Enter the code from your authenticator app.", email=email, otp=True), "Sign in", request)
            counter = mfa.verify_totp(p.mfa_box.open(acc["id"], sealed), otp, p.wall(), last)
            if counter is None or not S.use_totp_counter(acc["id"], counter):
                S.audit(email, "sign_in_failed", acc["id"], "second factor", _ip(request))
                return html(V.login("Sign-in failed. Check the code and try again.", email=email, otp=True), "Sign in", request,
                            status=401)
        return start_session(acc, request, "/admin" if acc["role"] == "admin" else (nxt or "/portal"))

    async def logout(request: Request):
        sess = current(request)
        if sess:
            f = await _form(request)
            if not csrf_ok(sess, f):
                return Response("missing or wrong CSRF token", status_code=403)
            S.end_session(request.cookies.get(p.cookie, ""))
            S.audit(sess["account"]["email"], "sign_out", sess["account"]["id"], "", _ip(request))
        r = RedirectResponse("/login", status_code=303)
        r.delete_cookie(p.cookie, path="/", secure=p.secure_cookies, httponly=True, samesite="lax")
        return r

    async def forgot(request: Request):
        if request.method != "POST":
            return html(V.simple_email_form("Reset your password", "/forgot", "We will email you a link to choose a new password.",
                                            "Send reset link"), "Reset password", request)
        if not same_origin(request):
            return Response("cross-origin form refused", status_code=403)
        email = _norm_email((await _form(request)).get("email", ""))
        acc = S.account_by_email(email) if EMAIL.match(email) else None
        if acc and not acc["disabled_at"] and p.limiter.hit("reset", email, 3, 3600) and p.limiter.hit("reset-ip", _ip(request), 10, 3600):
            await run_in_threadpool(mail_link, "reset", email, S.issue_email_token(acc["id"], "reset", RESET_TTL))
            S.audit(email, "password_reset_requested", acc["id"], "", _ip(request))
        return html(V.simple_email_form("Reset your password", "/forgot", "We will email you a link to choose a new password.",
                                        "Send reset link", info="If that address has an account, a reset link is on its way."),
                    "Reset password", request)

    async def reset(request: Request):
        if request.method != "POST":
            return html(V.reset_form(request.query_params.get("token", "")), "New password", request)
        if not same_origin(request):
            return Response("cross-origin form refused", status_code=403)
        f = await _form(request)
        tok = f.get("token", "")
        if f.get("password", "") != f.get("password2", ""):
            return html(V.reset_form(tok, "The passwords do not match."), "New password", request, status=400)
        try:
            pw = p.policy.check(f.get("password", ""))
        except ValidationError as ex:
            return html(V.reset_form(tok, str(ex).capitalize() + "."), "New password", request, status=400)
        aid = S.consume_email_token(tok, "reset")
        acc = S.account(aid) if aid else None
        if not acc or acc["disabled_at"]:
            return html(V.link_invalid("password reset"), "Link not valid", request, status=400)
        S.set_password(aid, await run_in_threadpool(p.hasher.hash, pw))
        S.mark_verified(aid)                 # the reset link proves the mailbox, like activation does
        S.end_all_sessions(aid)
        S.audit(acc["email"], "password_reset", aid, "all sessions ended", _ip(request))
        m = EM.password_changed(f"{p.base_url}/login")
        await run_in_threadpool(send, acc["email"], m["subject"], m["text"], m["html"])
        return RedirectResponse("/login?reset=1", status_code=303)

    # ---- signed in ------------------------------------------------------------------------------------------------------------------
    def need_user(request: Request) -> dict | None:
        return current(request)

    async def portal(request: Request):
        sess = need_user(request)
        if not sess:
            return RedirectResponse("/login", status_code=303)
        a = sess["account"]
        msg = {"trial": "Your 14-day trial licence is ready. Download it below.", "welcome": "Your account is active. Welcome to Ravnir."}
        m = next((v for k, v in msg.items() if request.query_params.get(k)), "")
        ck, offer = p.checkout, ""
        if ck is not None and ck.offer_ends is not None:
            today = datetime.fromtimestamp(p.wall(), timezone.utc).date()
            if ck.discount_id("annual", today):
                offer = (f"40% off your first year on every plan, applied at checkout. Ends {ck.offer_ends.day} "
                         f"{ck.offer_ends.strftime('%B %Y')}.")
        body = V.portal(a, sess["csrf"], S.trials(a["id"]), S.downloads(a["id"]), p.files, iso(S.clock()), m, p.site("contact.html"),
                        paid=S.paid(a["id"]), ck_ready=ck is not None, offer_text=offer)
        return html(body, "My portal", request, user=a, csrf=sess["csrf"], wide=True)

    async def downloads_view(request: Request):
        sess = need_user(request)
        if not sess:
            return RedirectResponse("/login", status_code=303)
        a = sess["account"]
        now = iso(S.clock())
        trials, paid = S.trials(a["id"]), S.paid(a["id"])
        has_lic = any(t["not_after"] > now for t in trials) or any(x["not_after"] > now for x in paid)
        body = V.downloads_page(p.files, has_lic, sess["csrf"], V.licence_card(trials, paid, now))
        return html(body, "Downloads", request, user=a, csrf=sess["csrf"], wide=True)

    async def buy(request: Request):
        """The purchase page: signed in, so the Paddle checkout carries this account's id and the licence can come back to it."""
        sess = need_user(request)
        if not sess:
            qs = f"plan={request.query_params.get('plan', '')[:16]}&cycle={request.query_params.get('cycle', 'annual')[:16]}"
            dest = f"/portal/buy?{qs}"
            return RedirectResponse(f"/login?next={quote(dest, safe='')}" if NEXT_OK.match(dest) else "/login", status_code=303)
        a, ck = sess["account"], p.checkout
        if ck is None:
            return html(V.buy_unavailable(p.site("contact.html")), "Buy", request, user=a, csrf=sess["csrf"], status=503)
        plan, cycle = request.query_params.get("plan", ""), request.query_params.get("cycle", "annual")
        price = ck.price_id(plan, cycle) if cycle in CK.CYCLES else None
        if plan not in CK.PLANS or not price:
            return html(V.buy_choose(), "Choose a plan", request, user=a, csrf=sess["csrf"], status=400)
        today = datetime.fromtimestamp(p.wall(), timezone.utc).date()
        disc = ck.discount_id(cycle, today)
        S.audit(a["email"], "buy_opened", a["id"], f"{plan} {cycle}", _ip(request))
        body = V.buy_page(a, plan, cycle, price, disc, ck, p.base_url)
        resp = html(body, "Subscribe", request, user=a, csrf=sess["csrf"], wide=True)
        resp.headers["X-Ravnir-Csp"] = "checkout"        # headers() relaxes the policy for this one page, see CHECKOUT_CSP
        return resp

    async def start_trial(request: Request):
        sess = need_user(request)
        if not sess:
            return RedirectResponse("/login", status_code=303)
        if not csrf_ok(sess, await _form(request)):
            return Response("missing or wrong CSRF token", status_code=403)
        a = sess["account"]
        with S.lock:
            if S.trials(a["id"]):
                return RedirectResponse("/portal", status_code=303)        # one self-service trial per account
            t = p.issuer.issue(f'{a["company"]} ({a["email"]})', S.clock())
            S.add_trial(license_id=t["license_id"], account_id=a["id"], not_after=t["not_after"], issued_by="self-service",
                        reason="first trial", document=t["document"])
        S.audit(a["email"], "trial_issued", a["id"], t["license_id"], _ip(request))
        m = EM.trial_ready(p.base_url, t["license_id"])
        await run_in_threadpool(send, a["email"], m["subject"], m["text"], m["html"])
        return RedirectResponse("/portal?trial=1", status_code=303)

    async def licence_file(request: Request):
        sess = need_user(request)
        if not sess:
            return RedirectResponse("/login", status_code=303)
        lid = request.path_params["license_id"]
        acc = sess["account"]
        owner = None if acc["role"] == "admin" else acc["id"]
        doc = S.trial_document(lid, owner) or S.paid_document(lid, owner)
        if not doc:
            return Response("not found", status_code=404)
        return Response(doc, media_type="application/json",
                        headers={"Content-Disposition": f'attachment; filename="ravnir-licence-{lid}.json"'})

    async def download(request: Request):
        sess = need_user(request)
        if not sess:
            return RedirectResponse("/login", status_code=303)
        name = request.path_params["name"]
        f = next((x for x in p.files if x["name"] == name), None)
        if not f:
            return Response("not found", status_code=404)
        S.record_download(sess["account"]["id"], name)
        S.audit(sess["account"]["email"], "download", sess["account"]["id"], name, _ip(request))
        return RedirectResponse(f["url"], status_code=303)

    async def account(request: Request):
        sess = need_user(request)
        if not sess:
            return RedirectResponse("/login", status_code=303)
        return html(V.account_page(sess["account"], sess["csrf"]), "Account", request, user=sess["account"], csrf=sess["csrf"], wide=True)

    async def change_password(request: Request):
        sess = need_user(request)
        if not sess:
            return RedirectResponse("/login", status_code=303)
        f = await _form(request)
        if not csrf_ok(sess, f):
            return Response("missing or wrong CSRF token", status_code=403)
        a = sess["account"]
        full = S.account_by_email(a["email"])
        def again(err="", info=""):
            return html(V.account_page(a, sess["csrf"], err, info), "Account", request, user=a, csrf=sess["csrf"], wide=True,
                        status=400 if err else 200)
        if not p.limiter.hit("pw-change", a["id"], 10, 900):
            return again("Too many attempts. Wait 15 minutes.")
        if not await run_in_threadpool(p.hasher.verify, f.get("current", ""), full["password_hash"]):
            return again("The current password is not right.")
        if f.get("password", "") != f.get("password2", ""):
            return again("The new passwords do not match.")
        try:
            pw = p.policy.check(f.get("password", ""), a["email"].split("@")[0])
        except ValidationError as ex:
            return again(str(ex).capitalize() + ".")
        S.set_password(a["id"], await run_in_threadpool(p.hasher.hash, pw))
        S.end_all_sessions(a["id"])
        S.audit(a["email"], "password_changed", a["id"], "all sessions ended", _ip(request))
        m = EM.password_changed(f"{p.base_url}/login")
        await run_in_threadpool(send, a["email"], m["subject"], m["text"], m["html"])
        return start_session(S.account(a["id"]), request, "/account")

    # ---- admin ----------------------------------------------------------------------------------------------------------------------
    def need_admin(request: Request) -> dict | None:
        sess = current(request)
        return sess if sess and sess["account"]["role"] == "admin" else None

    def forbidden(request: Request) -> Response:
        return RedirectResponse("/login", status_code=303) if not current(request) else Response("admins only", status_code=403)

    async def admin_home(request: Request):
        sess = need_admin(request)
        if not sess:
            return forbidden(request)
        rows = [a for a in S.accounts(limit=10) if a["role"] == "customer"]
        return html(V.admin_overview(S.figures(), rows), "Admin", request, user=sess["account"], csrf=sess["csrf"], wide=True)

    async def admin_accounts(request: Request):
        sess = need_admin(request)
        if not sess:
            return forbidden(request)
        q = (request.query_params.get("q") or "")[:100]
        return html(V.admin_accounts(S.accounts(q), q), "Customers", request, user=sess["account"], csrf=sess["csrf"], wide=True)

    async def admin_account(request: Request):
        sess = need_admin(request)
        if not sess:
            return forbidden(request)
        a = S.account(request.path_params["account_id"])
        if not a:
            return Response("not found", status_code=404)
        msg = {"disabled": "Account disabled; its sessions were ended.", "enabled": "Account enabled.", "resent": "Activation email sent.",
               "trial": "A new trial licence was issued."}.get(request.query_params.get("done", ""), "")
        body = V.admin_account(a, S.trials(a["id"]), S.downloads(a["id"]), S.audit_log(100, a["id"]), sess["csrf"], msg)
        return html(body, a["name"], request, user=sess["account"], csrf=sess["csrf"], wide=True)

    async def admin_action(request: Request):
        sess = need_admin(request)
        if not sess:
            return forbidden(request)
        f = await _form(request)
        if not csrf_ok(sess, f):
            return Response("missing or wrong CSRF token", status_code=403)
        a = S.account(request.path_params["account_id"])
        act = request.path_params["action"]
        if not a:
            return Response("not found", status_code=404)
        me, ip = sess["account"]["email"], _ip(request)
        if act in ("disable", "enable"):
            if a["role"] != "customer":
                return Response("admin accounts are managed on the server", status_code=400)
            S.set_disabled(a["id"], act == "disable")
            S.audit(me, f"account_{act}d", a["id"], a["email"], ip)
            done = f"{act}d"
        elif act == "resend":
            if a["verified_at"] or a["disabled_at"]:
                return Response("account is already active or disabled", status_code=400)
            await run_in_threadpool(mail_link, "verify", a["email"], S.issue_email_token(a["id"], "verify", VERIFY_TTL))
            S.audit(me, "activation_resent", a["id"], a["email"], ip)
            done = "resent"
        elif act == "trial":
            reason = (f.get("reason") or "").strip()[:200]
            if not reason or a["disabled_at"] or not a["verified_at"]:
                return Response("a reason is required, and the account must be active", status_code=400)
            t = p.issuer.issue(f'{a["company"]} ({a["email"]})', S.clock())
            S.add_trial(license_id=t["license_id"], account_id=a["id"], not_after=t["not_after"], issued_by=me, reason=reason,
                        document=t["document"])
            S.audit(me, "trial_issued", a["id"], f'{t["license_id"]}: {reason}', ip)
            done = "trial"
        else:
            return Response("unknown action", status_code=404)
        return RedirectResponse(f"/admin/accounts/{a['id']}?done={done}", status_code=303)

    async def admin_trials(request: Request):
        sess = need_admin(request)
        if not sess:
            return forbidden(request)
        names = {a["id"]: f'{a["name"]} ({a["company"]})' for a in S.accounts(limit=100000)}
        return html(V.admin_trials(S.trials(), names, iso(S.clock())), "Trials", request, user=sess["account"], csrf=sess["csrf"], wide=True)

    async def admin_audit(request: Request):
        sess = need_admin(request)
        if not sess:
            return forbidden(request)
        return html(V.admin_audit(S.audit_log(500)), "Audit log", request, user=sess["account"], csrf=sess["csrf"], wide=True)

    # ---- reviews --------------------------------------------------------------------------------------------------------------------
    async def review(request: Request):
        sess = need_user(request)
        if not sess:
            return RedirectResponse("/login", status_code=303)
        a = sess["account"]
        if a["role"] != "customer":
            return Response("customers only", status_code=403)
        mine = S.review_of(a["id"])
        if request.method == "GET":
            return html(V.review_form(a, sess["csrf"], mine), "Write a review", request, user=a, csrf=sess["csrf"])
        f = await _form(request)
        if not csrf_ok(sess, f):
            return Response("missing or wrong CSRF token", status_code=403)
        clean = {k: " ".join(str(f.get(k, "")).split()) for k in ("name", "role", "org")}
        clean["text"] = str(f.get("text", "")).strip().replace("\r\n", "\n")
        clean["stars"] = f.get("stars", "")
        def again(err):
            return html(V.review_form(a, sess["csrf"], mine, clean, err), "Write a review", request, user=a, csrf=sess["csrf"], status=400)
        if not p.limiter.hit("review", a["id"], 5, 3600):
            return again("Too many attempts. Try again in an hour.")
        if not 2 <= len(clean["name"]) <= 80 or len(clean["role"]) > 80 or len(clean["org"]) > 120:
            return again("Give a name of 2 to 80 characters; role and organisation are limited to 80 and 120.")
        if clean["stars"] not in ("1", "2", "3", "4", "5"):
            return again("Choose a rating from 1 to 5 stars.")
        if not 20 <= len(clean["text"]) <= 600:
            return again("The review needs 20 to 600 characters.")
        if f.get("consent") != "1":
            return again("Confirm that you wrote the review and agree to its publication.")
        rid = S.save_review(a["id"], clean["name"], clean["role"], clean["org"], int(clean["stars"]), clean["text"])
        S.audit(a["email"], "review_submitted", a["id"], rid, _ip(request))
        return html(V.review_form(a, sess["csrf"], S.review_of(a["id"]), info="Thank you. We will check your review and publish it."),
                    "Write a review", request, user=a, csrf=sess["csrf"])

    async def admin_reviews(request: Request):
        sess = need_admin(request)
        if not sess:
            return forbidden(request)
        msg = {"approve": "Review published.", "reject": "Review will not be published."}.get(request.query_params.get("done", ""), "")
        return html(V.admin_reviews(S.reviews(), sess["csrf"], msg), "Reviews", request, user=sess["account"], csrf=sess["csrf"], wide=True)

    async def admin_review_action(request: Request):
        sess = need_admin(request)
        if not sess:
            return forbidden(request)
        if not csrf_ok(sess, await _form(request)):
            return Response("missing or wrong CSRF token", status_code=403)
        act = request.path_params["action"]
        if act not in ("approve", "reject"):
            return Response("not found", status_code=404)
        r = S.decide_review(request.path_params["review_id"], "approved" if act == "approve" else "rejected", sess["account"]["email"])
        if not r:
            return Response("not found", status_code=404)
        S.audit(sess["account"]["email"], f"review_{act}d", r["account_id"], r["id"], _ip(request))
        return RedirectResponse(f"/admin/reviews?done={act}", status_code=303)

    async def reviews_json(_request: Request):
        """Approved reviews only, for the website build (scripts/pull_reviews.py). No email addresses or account ids."""
        import json as _json
        out = [{"name": r["name"], "role": r["role"], "org": r["org"], "stars": r["stars"], "text": r["text"], "approved": True}
               for r in S.reviews("approved")]
        return Response(_json.dumps({"reviews": out}, ensure_ascii=False), media_type="application/json")

    async def health(_request: Request):
        return Response('{"status":"ok"}', media_type="application/json")

    routes = [
        Route("/", home), Route("/healthz", health), Route("/start", start, methods=["GET", "POST"]),
        Route("/signup", signup, methods=["GET", "POST"]), Route("/verify", verify, methods=["GET", "POST"]),
        Route("/resend", resend, methods=["GET", "POST"]), Route("/login", login, methods=["GET", "POST"]),
        Route("/logout", logout, methods=["POST"]), Route("/forgot", forgot, methods=["GET", "POST"]),
        Route("/reset", reset, methods=["GET", "POST"]),
        Route("/portal", portal), Route("/portal/buy", buy), Route("/portal/downloads", downloads_view), Route("/portal/trial", start_trial, methods=["POST"]),
        Route("/portal/licence/{license_id}", licence_file), Route("/portal/download/{name}", download),
        Route("/account", account), Route("/account/password", change_password, methods=["POST"]),
        Route("/admin", admin_home), Route("/admin/accounts", admin_accounts), Route("/admin/accounts/{account_id}", admin_account),
        Route("/admin/accounts/{account_id}/{action}", admin_action, methods=["POST"]),
        Route("/admin/trials", admin_trials), Route("/admin/audit", admin_audit),
        Route("/portal/review", review, methods=["GET", "POST"]), Route("/admin/reviews", admin_reviews),
        Route("/admin/reviews/{review_id}/{action}", admin_review_action, methods=["POST"]), Route("/reviews.json", reviews_json),
        Mount("/static", StaticFiles(directory=str(STATIC)), name="static"),
    ]
    async def bad_form(_request: Request, ex: ValidationError):
        return Response(str(ex), status_code=413 if "too large" in str(ex) else 400)

    async def headers(request: Request, call_next):
        resp = await call_next(request)
        h = resp.headers
        if h.get("X-Ravnir-Csp") == "checkout":
            del h["X-Ravnir-Csp"]
            h["Content-Security-Policy"] = CHECKOUT_CSP
        else:
            h["Content-Security-Policy"] = ("default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; base-uri 'none'; "
                                            "frame-ancestors 'none'")
        h["X-Content-Type-Options"] = "nosniff"
        h["X-Frame-Options"] = "DENY"
        h["Referrer-Policy"] = "same-origin"
        h["Cross-Origin-Opener-Policy"] = "same-origin"
        if p.secure_cookies:
            h["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        if not request.url.path.startswith("/static/"):
            h["Cache-Control"] = "no-store"
        return resp

    app = Starlette(routes=routes, middleware=[Middleware(BaseHTTPMiddleware, dispatch=headers)],
                    exception_handlers={ValidationError: bad_form})
    return app
