"""ARGUS engine runner service: the production wrapper around `EngineRunner.serve` (validation, service identity, heartbeat, systemd notify).
It lives outside `argus_core` (which has no network/socket stack; sd_notify needs an AF_UNIX socket)."""
