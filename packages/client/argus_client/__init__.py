"""HTTP clients of the ARGUS API. Deliberately OUTSIDE `argus_core`, whose invariant (tests/security NoNetworkSurface) is that the library
contains no network stack; clients only ever talk to the authenticated API and never open the database."""
