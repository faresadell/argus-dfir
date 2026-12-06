"""Vendor billing ledger (SQLite, append-only). Every authentic webhook is stored once, keyed by the provider's event id, with the
exact body, its SHA-256 and what was done with it. Issued licences are stored alongside. Triggers refuse UPDATE and DELETE, so the
ledger is a record, not a state that can be quietly rewritten. The file is created mode 0600."""
from __future__ import annotations

import os
import sqlite3
import threading
from typing import Optional

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
  provider TEXT NOT NULL, event_id TEXT NOT NULL, event_type TEXT NOT NULL, occurred_at TEXT NOT NULL, received_at TEXT NOT NULL,
  body_sha256 TEXT NOT NULL, body BLOB NOT NULL, subscription_id TEXT, outcome TEXT NOT NULL, detail TEXT NOT NULL,
  PRIMARY KEY (provider, event_id));
CREATE TABLE IF NOT EXISTS licences (
  license_id TEXT PRIMARY KEY, provider TEXT NOT NULL, event_id TEXT NOT NULL, subscription_id TEXT NOT NULL, customer TEXT NOT NULL,
  plan TEXT NOT NULL, not_after TEXT NOT NULL, issued_at TEXT NOT NULL, document TEXT NOT NULL);
CREATE TRIGGER IF NOT EXISTS events_no_update BEFORE UPDATE ON events BEGIN SELECT RAISE(ABORT, 'billing ledger is append-only'); END;
CREATE TRIGGER IF NOT EXISTS events_no_delete BEFORE DELETE ON events BEGIN SELECT RAISE(ABORT, 'billing ledger is append-only'); END;
CREATE TRIGGER IF NOT EXISTS licences_no_update BEFORE UPDATE ON licences BEGIN SELECT RAISE(ABORT, 'billing ledger is append-only'); END;
CREATE TRIGGER IF NOT EXISTS licences_no_delete BEFORE DELETE ON licences BEGIN SELECT RAISE(ABORT, 'billing ledger is append-only'); END;
"""


class Ledger:
    def __init__(self, path: str) -> None:
        if path != ":memory:" and not os.path.exists(path):
            os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600))
        self._db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self._db.execute("PRAGMA journal_mode=WAL" if path != ":memory:" else "PRAGMA journal_mode=MEMORY")
        self._db.executescript(SCHEMA)
        self.lock = threading.Lock()   # one event is decided and written at a time: no two deliveries race to issue

    def close(self) -> None:
        self._db.close()

    def seen(self, provider: str, event_id: str) -> Optional[dict]:
        r = self._db.execute("SELECT outcome, detail FROM events WHERE provider=? AND event_id=?", (provider, event_id)).fetchone()
        return {"outcome": r[0], "detail": r[1]} if r else None

    def licence_exists(self, license_id: str) -> bool:
        return self._db.execute("SELECT 1 FROM licences WHERE license_id=?", (license_id,)).fetchone() is not None

    def record(self, *, provider, event_id, event_type, occurred_at, received_at, body_sha256, body, subscription_id, outcome, detail,
               licence: Optional[dict] = None) -> None:
        """Event and (optional) licence in ONE transaction: a licence never exists without the event that caused it."""
        cur = self._db.cursor()
        cur.execute("BEGIN IMMEDIATE")
        try:
            cur.execute("INSERT INTO events VALUES (?,?,?,?,?,?,?,?,?,?)", (provider, event_id, event_type, occurred_at, received_at,
                                                                            body_sha256, body, subscription_id, outcome, detail))
            if licence:
                cur.execute("INSERT INTO licences VALUES (?,?,?,?,?,?,?,?,?)",
                            (licence["license_id"], provider, event_id, subscription_id, licence["customer"], licence["plan"],
                             licence["not_after"], received_at, licence["document"]))
            cur.execute("COMMIT")
        except BaseException:
            cur.execute("ROLLBACK")
            raise

    def events(self, limit: int = 100) -> list:
        cols = ("provider", "event_id", "event_type", "occurred_at", "received_at", "body_sha256", "subscription_id", "outcome", "detail")
        return [dict(zip(cols, r)) for r in self._db.execute(
            f"SELECT {', '.join(cols)} FROM events ORDER BY received_at DESC, rowid DESC LIMIT ?", (limit,))]

    def licences(self, subscription_id: Optional[str] = None) -> list:
        cols = ("license_id", "provider", "event_id", "subscription_id", "customer", "plan", "not_after", "issued_at")
        q, args = f"SELECT {', '.join(cols)} FROM licences", ()
        if subscription_id:
            q, args = q + " WHERE subscription_id=?", (subscription_id,)
        return [dict(zip(cols, r)) for r in self._db.execute(q + " ORDER BY issued_at, rowid", args)]

    def licence_document(self, license_id: str) -> Optional[str]:
        r = self._db.execute("SELECT document FROM licences WHERE license_id=?", (license_id,)).fetchone()
        return r[0] if r else None
