# Ravnir vendor stack (portal + billing + HTTPS) on one server

One small Linux server (Ubuntu 24.04, 1 GB RAM or more, Docker). Caddy gets HTTPS certificates by itself. Two public names, both
pointing at the server's IP:

- `portal.ravnir.org`: the customer portal (sign-up, trial, checkout, licences).
- `hooks.ravnir.org`: only `/webhooks/paddle` is forwarded to billing; everything else answers 404.

**Status:** `compose.yaml` passes `docker compose config`. The images have not been built or run yet (no Docker daemon where this was
written). The first start on the server is the first real test.

## Steps

1. **DNS**: two A records, `portal` and `hooks`, to the server's IPv4 address.
2. **Install Docker** on the server: `curl -fsSL https://get.docker.com | sh`. Open ports 80 and 443 only.
3. **Get the code**: `git clone https://github.com/faresadell/Ravnir.git && cd Ravnir/deploy/vendor`.
4. **Keys, on your own computer, never on GitHub** (`docs/PORTAL.md` step 1, `docs/BILLING.md`): one trial key (`trial-2027`) for the
   portal and one vendor key (`vendor-2027`) for billing, each an encrypted `.pem` with its passphrase in a file. Add both public key
   lines to `packages/core/argus_core/license_keys.txt` of the release build.
5. **Secrets on the server**, all mode 0600 and owned by the container user:

   ```sh
   mkdir -p secrets/portal secrets/billing
   # portal: trial.pem trial.pass mfa.key smtp.pass      billing: vendor.pem vendor.pass paddle-webhook.secret
   python3 -c "import os; print(os.urandom(32).hex())" > secrets/portal/mfa.key
   chmod 600 secrets/portal/* secrets/billing/*
   sudo chown -R 10002:10002 secrets/portal && sudo chown -R 10003:10003 secrets/billing
   ```
6. **Settings**: `cp portal.env.example portal.env`, `cp billing.env.example billing.env`, edit them. Email: create a free Resend account, verify `ravnir.org` there (it gives you DNS records to add), create an API key and save it as `secrets/portal/resend.key` (chmod 600, owner 10002). Never paste the key anywhere else. Create `.env`
   with `RAVNIR_DOMAIN=ravnir.org`.
7. **Start**: `docker compose up -d --build`, then `docker compose logs -f`. The portal and billing refuse to start on any unsafe
   setting and say why.
8. **First admin**: `docker compose exec portal python -m argus_portal create-admin --email you@ravnir.org --name "Your Name"`.
9. **Paddle**: destination URL `https://hooks.ravnir.org/webhooks/paddle`; put its secret in `secrets/billing/paddle-webhook.secret`
   and run `docker compose restart billing`. Approve `portal.ravnir.org` under Checkout settings, Website approval.
10. **Website**: set `"portal_url": "https://portal.ravnir.org"` and `"online_checkout": true` in `site/site.json` only after steps 7
    to 9 work, then rebuild the site.
11. **Back up** the `portal-data` and `billing-data` volumes (`docs/PORTAL.md`, *Deploying*, step 8). The billing ledger is the
    record of what customers paid for.
