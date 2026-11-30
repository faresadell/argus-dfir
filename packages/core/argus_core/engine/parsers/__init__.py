"""Bounded, pure-Python, offline parsers used by engine specialists. They take BYTES (already read within a limit by the service), never open files or
sockets, never execute content, and report what the bytes show; a malformed record stops the parse with an explicit `errors` entry (no guessing)."""
