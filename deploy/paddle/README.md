# Paddle live catalog (public ids only)

- `price-map.live.json` is for `ARGUS_BILLING_PRICE_MAP` (billing service).
- `checkout.live.json` is for `ARGUS_PORTAL_CHECKOUT` (portal). `client_token` is the public client-side token (`live_...`) from Paddle, Authentication, Client-side tokens. It is meant to be public.
- Never put an API key, the webhook secret, or anything starting `pdl_` or `ntfset_` in these files.
- The 40% launch offer ends on 2027-02-01 (the site, the portal and the two Paddle discounts all use that date).
