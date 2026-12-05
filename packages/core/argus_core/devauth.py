"""DEVELOPMENT/TEST ONLY identity source. It does NOT authenticate: it trusts the username it is given.

It exists so the authorization layer can be exercised end to end. It refuses to be built when ARGUS_ENV=production
and the CLI additionally requires ARGUS_DEV_AUTH=1. Identities come from a JSON file (no passwords, no secrets):
  {"users": [{"username": "alice", "subject_id": "u-1", "roles": ["examiner"], "disabled": false}]}
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Mapping

from .auth import Principal, issue_principal
from .errors import AuthenticationError, ConfigError


class DevIdentityAuthenticator:
    def __init__(self, users: list[dict], env: str = "development") -> None:
        if env == "production":
            raise ConfigError("the development identity authenticator is refused when ARGUS_ENV=production")
        self._users: dict[str, dict] = {}
        for u in users:
            name = u["username"]
            if name in self._users:
                raise ConfigError(f"duplicate dev username: {name}")
            self._users[name] = {"subject_id": u["subject_id"], "roles": tuple(u.get("roles", ())),
                                 "disabled": bool(u.get("disabled", False))}

    @classmethod
    def from_file(cls, path, env: str = "development") -> "DevIdentityAuthenticator":
        try:
            data = json.loads(Path(path).read_text(encoding="utf-8"))
            return cls(list(data["users"]), env)
        except (OSError, ValueError, KeyError, TypeError) as e:
            raise ConfigError(f"cannot load dev identities: {type(e).__name__}") from e

    def disable(self, username: str) -> None:
        self._users[username]["disabled"] = True

    def authenticate(self, credentials: Mapping[str, str]) -> Principal:
        u = self._users.get(credentials.get("username", ""))
        if u is None or u["disabled"]:
            raise AuthenticationError("unknown or disabled identity")
        return issue_principal(self, u["subject_id"], credentials["username"], u["roles"])

    def is_current(self, principal: Principal) -> bool:
        if principal.issued_by is not self:
            return False
        u = self._users.get(principal.username)
        return bool(u) and not u["disabled"] and u["subject_id"] == principal.subject_id \
            and frozenset(u["roles"]) == frozenset(r.value for r in principal.roles)

    def authz_state(self, subject_id: str):
        """(roles, disabled) for a subject id, or None. Lets the Phase 23 engine re-check a requester it holds no credentials for."""
        for u in self._users.values():
            if u["subject_id"] == subject_id:
                return tuple(u["roles"]), bool(u["disabled"])
        return None
