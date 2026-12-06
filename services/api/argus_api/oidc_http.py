"""HTTP transport for OpenID Connect (discovery, JWKS, token endpoint), injected into argus_core.oidc.OidcClient. It lives in the API
package because argus_core has no network stack. One request per call, a 10 s timeout, a 1 MiB response cap and no redirects. The URL has
already been checked by OidcClient (https, or loopback http in tests)."""
from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Optional

from argus_core.errors import AuthenticationError

MAX_BYTES = 1024 * 1024


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **kw):   # a provider endpoint that redirects is refused, never followed to another host
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


def fetch_json(url: str, data: Optional[bytes] = None, headers: Optional[dict] = None) -> dict:
    req = urllib.request.Request(url, data=data, headers={"Accept": "application/json", "User-Agent": "argus-oidc/1", **(headers or {})})
    try:
        with _OPENER.open(req, timeout=10) as r:      # noqa: S310 - scheme checked by OidcClient._http
            body = r.read(MAX_BYTES + 1)
    except urllib.error.HTTPError as ex:
        detail = ""
        try:
            detail = json.loads(ex.read(4096) or b"{}").get("error", "")
        except Exception:  # noqa: BLE001
            pass
        raise AuthenticationError(f"the identity provider refused the request (HTTP {ex.code}{', ' + detail if detail else ''})") from None
    except (urllib.error.URLError, OSError) as ex:
        raise AuthenticationError(f"the identity provider is unreachable ({getattr(ex, 'reason', ex)})") from None
    if len(body) > MAX_BYTES:
        raise AuthenticationError("the identity provider's response is too large")
    try:
        out = json.loads(body)
    except ValueError:
        raise AuthenticationError("the identity provider did not return JSON") from None
    if not isinstance(out, dict):
        raise AuthenticationError("the identity provider returned an unexpected document")
    return out
