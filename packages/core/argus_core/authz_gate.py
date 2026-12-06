"""The `@requires` gate shared by EvidenceService and its domain mixins (incidents, hunts, endpoints)."""
from __future__ import annotations

import functools
import inspect
from typing import Optional

from .auth import Permission


def requires(permission: Permission, target_kind: Optional[str] = None, target_arg: Optional[str] = None):
    """Deny-by-default gate. The wrapped method's first argument after self MUST be the Principal.
    Authentication state and permission are checked before the body runs; denials by an authenticated
    principal are written to the audit chain."""
    def deco(fn):
        sig = inspect.signature(fn)

        @functools.wraps(fn)
        def wrapper(self, principal, *args, **kwargs):
            bound = sig.bind(self, principal, *args, **kwargs)
            target = bound.arguments.get(target_arg) if target_arg else None
            self._authorize(principal, permission, target_kind, target)
            return fn(self, principal, *args, **kwargs)
        wrapper.__required_permission__ = permission
        return wrapper
    return deco
