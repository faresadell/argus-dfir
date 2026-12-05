# argus-client

Standard-library-only client for the ARGUS engine API.

```
pip install ./packages/client            # from a checkout of the repository (no third-party dependencies)
argus-core login --username U            # writes the private session file the client reads (or export ARGUS_SESSION_TOKEN)
export ARGUS_API_URL=https://argus.example:8443
argus-engine submit --case CASE --capability evidence.describe --evidence EV --tool evidence.describe --permission case.read
argus-engine status --request REQUEST_ID --wait 60 --events --result
```

`argus-engine-submit` and `argus-engine-status` are equivalent entry points. The session token comes from `ARGUS_SESSION_TOKEN` or the private session
file (never from the command line) and is never printed. Cleartext `http://` to a non-loopback host is refused unless `ARGUS_ALLOW_HTTP=1`.
Exit codes: 0 ok, 2 invalid input, 3 not found, 4 not authenticated, 5 not authorized, 7 queue saturated/unavailable (nothing was queued),
8 API unreachable. See docs/spec/ENGINE.md.
