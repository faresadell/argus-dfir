"""ARGUS DFIR HTTP API (versioned, /v1). A thin transport layer over `argus_core.service.EvidenceService`:
it authenticates the caller, validates the request, calls ONE service method and serialises the result.
All authorization (roles, case membership, integrity gates, audit) stays in the service; nothing is duplicated here."""
API_VERSION = "1.0.0"
