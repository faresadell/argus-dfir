# Billing (vendor side)

`services/billing/argus_billing` turns payment-provider webhooks into signed Ravnir licences. It runs **at the vendor**, on a host
the vendor controls. It is never part of a customer deployment, and customer installs never contact it: licences stay offline
documents (docs/LICENSING.md). Entitlements are enforced by the server-side licence check, never by anything in a browser.

The first provider is **Paddle Billing**. The core (`provider.py`, `billing.py`, `store.py`) does not know which provider sent an event,
so a second adapter can be added next to `paddle.py`.

## What it does

1. `POST /webhooks/paddle` reads the raw body (at most 1 MiB) and checks the `Paddle-Signature` header **before** parsing anything:
   HMAC-SHA256 with the notification secret over `"<ts>:<raw body>"`, hex, compared in constant time. Several `h1` values and several
   configured secrets are accepted, so secrets can be rotated. A timestamp more than `ARGUS_BILLING_SIGNATURE_TOLERANCE_S`
   (default 300 s) away from the clock is rejected as a replay. The scheme was checked against Paddle's official Python SDK
   (paddle-python-sdk 1.20.0), and its published test vector is in `tests/billing/test_billing.py`.
2. An authentic event is recorded once in the ledger, keyed by the provider's event id. A repeated delivery returns `duplicate` and
   changes nothing.
3. A licence is issued only when all of these hold:
   - the event is a subscription event with status `active`;
   - **exactly one** of its prices is in the price map;
   - its billing period ends in the future, counting the grace period.

   Otherwise the outcome is one of:

   | Outcome | Meaning |
   |---|---|
   | `unmapped` | No price on the subscription is in the price map. |
   | `ambiguous` | More than one price is in the price map. |
   | `stale` | The billing period and its grace have already ended. |
   | `rejected` | The subscription has no billing period. |
   | `recorded` | Every other status or event type (`canceled`, `paused`, `past_due`, `trialing`, transactions and so on). |

   In none of these cases is a licence issued: the service never guesses an entitlement.
4. The licence it issues has these fields:

   | Field | Value |
   |---|---|
   | `plan`, `seats`, `max_cases`, `deployment` | From the price map. |
   | `customer` | The subscription's `custom_data.argus_customer` if present, otherwise the Paddle customer id. |
   | `not_after` | The end of the billing period plus `ARGUS_BILLING_GRACE_DAYS` (default 7). |
   | `license_id` | `P-<subscription>-<period end>-<hash of terms>`. |

   Because the licence id is built from these values, a redelivered or repeated event can never issue a second licence for the same
   terms. A renewal (new period end) or a seat change (new terms) issues a new licence. Each document is verified against the public
   key before it is stored.

Cancellation does not revoke anything: an offline licence cannot be called back. A licence that is not renewed expires at its
`not_after`, and the product then goes read-only (docs/LICENSING.md). This is deliberate and is stated in the terms (**legal review**).

## Ledger

`ARGUS_BILLING_DB` is a SQLite file, created with mode 0600, that holds two tables:

- `events`: every authentic event, with its exact body, the body's SHA-256 and the outcome.
- `licences`: every licence issued.

Triggers refuse UPDATE and DELETE on both tables. An event and the licence it caused are written in one transaction. Back the file up
like any financial record.

## Configuration

| Variable | |
|---|---|
| `ARGUS_BILLING_DB` | Ledger path. |
| `ARGUS_BILLING_PADDLE_SECRETS_FILE` | The notification destination's secret key(s), one per line. Mode 0600. |
| `ARGUS_BILLING_VENDOR_KEY_FILE` | The licence-signing key. It must be **encrypted** PKCS#8; make it with `scripts/license_issue.py keygen`. Mode 0600. |
| `ARGUS_BILLING_VENDOR_KEY_PASSPHRASE_FILE` | Its passphrase. Mode 0600. |
| `ARGUS_BILLING_VENDOR_KEY_ID` | The key id, as published in `license_keys.txt`. |
| `ARGUS_BILLING_PRICE_MAP` | A JSON file, for example `{"pri_01...": {"plan": "team", "seats_per_unit": 1}, "pri_02...": {"plan": "enterprise", "max_cases": 500}}`. |
| `ARGUS_BILLING_GRACE_DAYS` | Default 7 (0–60). |
| `ARGUS_BILLING_SIGNATURE_TOLERANCE_S` | Default 300 (1–900). |

Plans in the price map must be paid plans: `trial` is refused, and trials are issued with `scripts/license_issue.py trial`. A price
entry gives either fixed `seats` or `seats_per_unit`, which is multiplied by the item quantity.

## Running and operating

```
python -m argus_billing serve --host 127.0.0.1 --port 8090   # behind the vendor's TLS reverse proxy
python -m argus_billing events --limit 20                     # what arrived and what was done
python -m argus_billing licences [--subscription sub_...]
python -m argus_billing licence P-sub_...                     # the signed document to send to the customer
```

Delivery to the customer: `python -m argus_portal import-licences` (docs/PORTAL.md, *Paid licences*) copies each issued licence into the
customer's portal account, found from the checkout's `custom_data.portal_account`, and emails it. Billing is not changed by this: the
portal reads the ledger read-only and holds only public keys. Without that custom data, or before the checkout exists, an operator
sends the document printed by `licence` (it contains no secret).

## What the owner must do (not done here)

- Create the Paddle account, the products and prices, and a notification destination pointing at `/webhooks/paddle`. Put its secret in
  the secrets file. Live credentials never enter this repository.
- Create the vendor signing key on the owner's own machine (see the signing instructions at the end of the launch program) and publish
  the public key line in the release build's `license_keys.txt`.
- Have the terms of sale, refund policy and the "licences expire, they are not revoked" wording reviewed by a lawyer.

## Tests

`tests/billing/test_billing.py` covers:

- the official SDK test vector, plus wrong-secret, malformed-header and replay rejections, and rotation;
- the rule that the signature is checked before parsing;
- issuance, duplicates and redeliveries;
- renewal and seat changes;
- every no-issue outcome;
- the append-only triggers and price-map validation;
- the HTTP endpoint (401, 400, 413, 405);
- configuration rules: encrypted key, owner-only files, wrong passphrase.

No test contacts Paddle.

## Price map for the Paddle catalog (list prices)

`ARGUS_BILLING_PRICE_MAP` is a JSON file from price id to plan. Replace the ids with the ones in your Paddle catalog (sandbox and live
have different ids, so keep one file for each). Team is billed per examiner: the quantity of the price becomes the seat count.

```json
{
  "pri_INDIVIDUAL_MONTHLY": {"plan": "individual", "seats": 1},
  "pri_INDIVIDUAL_ANNUAL":  {"plan": "individual", "seats": 1},
  "pri_PROFESSIONAL_MONTHLY": {"plan": "professional", "seats": 1},
  "pri_PROFESSIONAL_ANNUAL":  {"plan": "professional", "seats": 1},
  "pri_TEAM_MONTHLY": {"plan": "team", "seats_per_unit": 1},
  "pri_TEAM_ANNUAL":  {"plan": "team", "seats_per_unit": 1}
}
```

The live ids are committed in `deploy/paddle/price-map.live.json` (public ids only, checked by `tests/billing/test_paddle_catalog.py`).

Catalog as configured on 2026-12-19 (USD, tax excluded): Individual 60 monthly / 600 annual; Professional 120 / 1200; Team 110 / 1080
per examiner, quantity 1 to 10. Each launch discount (40%) is applied by Paddle at checkout; licences do not depend on it.
