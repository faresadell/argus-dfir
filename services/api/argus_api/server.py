"""Runs the API with uvicorn. Configuration comes from ARGUS_* environment variables (core + API); every unsafe
combination is refused before anything is bound. Example: `python -m argus_api` (see docs/spec/API.md)."""
from __future__ import annotations

import logging
import sys

from argus_core.auth import UnconfiguredAuthenticator
from argus_core.config import Config
from argus_core.errors import ArgusError, ConfigError
from argus_core.service import EvidenceService

from .app import create_app
from .settings import ApiSettings


def build(cfg: Config, settings: ApiSettings):
    if cfg.auth.mode != "session":
        raise ConfigError("the API requires ARGUS_AUTH=session")
    from argus_core.cli import _auth_factory  # the same authenticator construction as the CLI
    svc = EvidenceService.from_config(cfg, _auth_factory(cfg.auth, cfg.env), inprocess_analysis=False,
                                      max_queued_jobs=settings.job_queue_max)
    import os
    from argus_core.oidc import OidcClient, OidcSettings, read_secret_file
    oidc = OidcSettings.from_env(os.environ, cfg.env, read_secret_file)   # None unless ARGUS_OIDC_ISSUER is set; ConfigError if half-configured
    if oidc is not None:
        from .oidc_http import fetch_json
        svc.oidc = OidcClient(oidc, fetch_json)
    return svc, create_app(svc, settings)


def main(argv=None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    try:
        import uvicorn
        cfg = Config.from_env()
        settings = ApiSettings.from_env(env=cfg.env)
        svc, app = build(cfg, settings)
    except ArgusError as e:
        print(f"refusing to start: {e}", file=sys.stderr)
        return 2
    uvicorn.run(app, host=settings.host, port=settings.port, ssl_certfile=settings.tls_cert_file,
                ssl_keyfile=settings.tls_key_file, access_log=False, server_header=False, proxy_headers=False,
                lifespan="off", timeout_keep_alive=5, limit_concurrency=200, log_config=None)
    return 0


if __name__ == "__main__":
    sys.exit(main())
