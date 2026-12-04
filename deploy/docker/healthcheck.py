"""Container health probe for the API: GET https://api:<port>/readyz, verifying the server certificate against the internal CA.
Exit 0 healthy, 1 otherwise. Prints nothing secret (no token is used: /readyz needs no authentication)."""
import os
import ssl
import sys
import urllib.request

port = os.environ.get("ARGUS_API_PORT", "8000")
ca = os.environ.get("ARGUS_HEALTH_CA_FILE", "/run/argus-tls/ca.crt")
host = os.environ.get("ARGUS_HEALTH_HOST", "api")  # must be in ARGUS_ALLOWED_HOSTS and in the certificate
ctx = ssl.create_default_context(cafile=ca)
try:
    with urllib.request.urlopen(f"https://{host}:{port}/readyz", context=ctx, timeout=4) as r:
        sys.exit(0 if r.status == 200 else 1)
except Exception as e:  # noqa: BLE001
    print(f"unhealthy: {type(e).__name__}", file=sys.stderr)
    sys.exit(1)
