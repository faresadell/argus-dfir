# Website

`scripts/build_site.py` builds the public website from `site/` into `dist/site/`. The output is static HTML with one stylesheet. It has
no JavaScript, no cookies, no fonts or analytics from third parties, and a Content-Security-Policy that allows only its own stylesheet.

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

The **Current limits** page is generated from every row that is not V, with the gap text from the ledger. When a capability is
downgraded in the ledger, the next build either refuses or moves it to the limits page. Copy outside `claims.json` (hero, security,
pricing) is kept to statements that are also V in the ledger, and it is reviewed with the same rule.

## Release gate

`--release` refuses to build when any of these is true:

- a value in `site/site.json` is still a `[placeholder]`: company, sales and support addresses;
- `legal_reviewed` is false;
- there is no release manifest;
- a download has no `https://` URL or no SHA-256.

Legal pages are drafts with a visible notice until `legal_reviewed` is true. At that point the reviewed texts must exist as
`site/legal/privacy.html` and `site/legal/terms.html`. Their content is **legal review** and is not written here.

The download page shows files only from a release manifest. Without one, it says there is no public release. It never shows a
placeholder link.

## Pricing

`pricing_mode` is `contact` (the owner's decision): plans are described and prices are quoted on request. Public prices are refused
until they are decided and implemented.

## Hosting (owner)

Serve `dist/site/` from any static host over HTTPS. Add these response headers, because a `<meta>` policy cannot set them:

- `Content-Security-Policy: frame-ancestors 'none'`
- `X-Content-Type-Options: nosniff`
- `Referrer-Policy: no-referrer`
- `Strict-Transport-Security`

The domain, the host account and DNS belong to the owner.

## Tests

`tests/unit/test_site.py` covers:

- the real claims all map to V rows;
- an unverified, missing or ambiguous row is refused;
- an unknown ledger status is refused;
- HTML is escaped;
- pages make no remote references and contain no scripts;
- the release gate;
- public pricing is refused.

The pages were also loaded in Chromium with every non-local request recorded. There were none, and the console showed no errors.
