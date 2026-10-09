"""Exception types. All security-relevant failures raise; nothing is silently ignored."""


class ArgusError(Exception):
    """Base class."""


class ValidationError(ArgusError):
    """Bad input (actor, source, parameters)."""


class NotFoundError(ArgusError):
    """Referenced case or evidence does not exist."""


class QuotaExceededError(ArgusError):
    """Input larger than the permitted maximum."""


class EvidenceIntegrityError(ArgusError):
    """Evidence bytes do not match the recorded hash, or are missing/unreadable."""
