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


class EvidenceDisposedError(EvidenceIntegrityError):
    """The evidence bytes were disposed of under the retention policy; the record and its hashes remain."""


class ConfigError(ArgusError):
    """Missing or unsafe configuration. Raised instead of falling back to a default that weakens security."""


class SchemaError(ArgusError):
    """The database schema is not the one this build was written for (run migrations; never auto-DDL)."""


class AuthenticationError(ArgusError):
    """No valid authenticated principal (missing, forged, revoked, or no authentication backend configured)."""


class AuthorizationError(ArgusError):
    """The authenticated principal lacks the permission required for the operation."""


class ToolUnavailableError(ArgusError):
    """The analysis tool (or the isolation it requires) is not installed or cannot run here. Never faked."""


class QueueFullError(ArgusError):
    """Too many analysis jobs are queued or running (back-pressure; the caller may retry later)."""


class LeaseLostError(ArgusError):
    """A worker tried to change a job it no longer holds (lease expired and the job was recovered or finished)."""
