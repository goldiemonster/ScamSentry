"""Durable history progress for Gmail fixture transports. No live provider setup."""

import secrets
import sqlite3
import time
from collections.abc import Callable
from enum import StrEnum
from functools import partial

from app.providers.base import HistoryExpired
from app.providers.gmail_history import HistoryScan, InvalidHistoryResponse, read_history_batch
from app.security import CONSENT_VERSION, Store, digest

FetchConnectionHistory = Callable[[str, dict[str, str | int]], tuple[int, object]]
ReadLocalCheckpoint = Callable[[sqlite3.Connection, str], int]


class SyncStatus(StrEnum):
    INACTIVE = "inactive"
    SUPERSEDED = "superseded"
    PARTIAL = "partial"
    COMPLETE = "complete"
    RECOVERY_REQUIRED = "recovery_required"


class GmailHistorySync:
    def __init__(self, store: Store, clock: Callable[[], float] = time.time):
        self.store = store
        self.clock = clock
        with store.transaction() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS gmail_history_connections (
                       account TEXT PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
                       connection_id TEXT NOT NULL UNIQUE,
                       activated_at REAL NOT NULL,
                       cursor TEXT NOT NULL,
                       page_token TEXT,
                       revision INTEGER NOT NULL DEFAULT 0,
                       recovery_required INTEGER NOT NULL DEFAULT 0 CHECK(recovery_required IN (0, 1)),
                       recovered_revision INTEGER)""")
            connection_columns = {row["name"] for row in db.execute("PRAGMA table_info(gmail_history_connections)")}
            if "recovered_revision" not in connection_columns:
                db.execute("ALTER TABLE gmail_history_connections ADD COLUMN recovered_revision INTEGER")
            db.execute("""CREATE TABLE IF NOT EXISTS gmail_history_candidates (
                       connection_id TEXT NOT NULL REFERENCES gmail_history_connections(connection_id) ON DELETE CASCADE,
                       message_id TEXT NOT NULL,
                       ready INTEGER NOT NULL DEFAULT 0 CHECK(ready IN (0, 1)),
                       PRIMARY KEY (connection_id, message_id))""")
            candidate_columns = {row["name"] for row in db.execute("PRAGMA table_info(gmail_history_candidates)")}
            for name, definition in (
                ("state", "TEXT NOT NULL DEFAULT 'pending'"),
                ("attempts", "INTEGER NOT NULL DEFAULT 0"),
                ("due_at", "REAL NOT NULL DEFAULT 0"),
                ("lease_token", "TEXT"),
                ("lease_until", "REAL"),
            ):
                if name not in candidate_columns:
                    db.execute(f"ALTER TABLE gmail_history_candidates ADD COLUMN {name} {definition}")
            db.execute("""CREATE TABLE IF NOT EXISTS gmail_history_page_tokens (
                       connection_id TEXT NOT NULL REFERENCES gmail_history_connections(connection_id) ON DELETE CASCADE,
                       token_hash TEXT NOT NULL,
                       PRIMARY KEY (connection_id, token_hash))""")
            # Regranting consent must start a new connection rather than revive the old scan.
            db.execute("""CREATE TRIGGER IF NOT EXISTS gmail_history_withdraw_consent
                       AFTER UPDATE OF consent, consent_version ON accounts
                       WHEN NEW.consent = 0 OR NEW.consent_version IS NOT OLD.consent_version
                       BEGIN
                           DELETE FROM gmail_history_connections WHERE account = NEW.id;
                       END""")

    def connect(self, account: str, start_cursor: str) -> str | None:
        """Open an explicitly requested fixture connection at its activation cursor."""
        scan = HistoryScan(start_cursor)
        connection_id = secrets.token_hex(16)
        with self.store.transaction() as db:
            now = self.clock()
            created = db.execute("""INSERT INTO gmail_history_connections (account, connection_id, activated_at, cursor)
                                 SELECT id, ?, ?, ? FROM accounts
                                 WHERE id = ? AND expires > ? AND consent = 1 AND consent_version = ?
                                 ON CONFLICT(account) DO NOTHING""",
                                 (connection_id, now, scan.start_cursor, account, now, CONSENT_VERSION)).rowcount
        return connection_id if created else None

    def disconnect(self, account: str) -> None:
        with self.store.transaction() as db:
            db.execute("DELETE FROM gmail_history_connections WHERE account = ?", (account,))

    def active_connection(self, db: sqlite3.Connection, account: str) -> sqlite3.Row | None:
        return db.execute("""SELECT c.* FROM gmail_history_connections c JOIN accounts a ON a.id = c.account
                          WHERE c.account = ? AND a.expires > ? AND a.consent = 1 AND a.consent_version = ?""",
                          (account, self.clock(), CONSENT_VERSION)).fetchone()

    @staticmethod
    def recovery_ticket(connection_id: str, revision: int) -> str:
        return digest(f"gmail-fixture-recovery:{connection_id}:{revision}")

    def recover(self, account: str, ticket: str, read_checkpoint: ReadLocalCheckpoint) -> bool:
        """Use the current local checkpoint while holding the same write transaction as consent."""
        with self.store.transaction() as db:
            connection = self.active_connection(db, account)
            if connection is None:
                return False
            connection_id = connection["connection_id"]
            required = connection["recovery_required"]
            revision = connection["revision"] if required else connection["recovered_revision"]
            if revision is None or ticket != self.recovery_ticket(connection_id, revision):
                return False
            if not required:
                return True

            newest = read_checkpoint(db, connection_id)
            if newest < int(connection["cursor"]):
                return False
            db.execute("""UPDATE gmail_history_connections
                       SET cursor = ?, recovery_required = 0, recovered_revision = revision, revision = revision + 1
                       WHERE connection_id = ?""", (str(newest), connection_id))
            return True

    def sync(self, account: str, fetch: FetchConnectionHistory) -> SyncStatus:
        """Fetch and apply one history page for the current connection."""
        with self.store.transaction(read_only=True) as db:
            before = self.active_connection(db, account)
        if before is None:
            return SyncStatus.INACTIVE
        if before["recovery_required"]:
            return SyncStatus.RECOVERY_REQUIRED

        connection_id = before["connection_id"]
        scan = HistoryScan(before["cursor"], before["page_token"])
        try:
            batch = read_history_batch(partial(fetch, connection_id), scan, page_budget=1)
        except HistoryExpired:
            batch = None

        with self.store.transaction() as db:
            current = self.active_connection(db, account)
            if (current is None or current["connection_id"] != connection_id
                    or current["revision"] != before["revision"]):
                return SyncStatus.SUPERSEDED

            if batch is None:
                db.execute("DELETE FROM gmail_history_candidates WHERE connection_id = ? AND ready = 0", (connection_id,))
                db.execute("DELETE FROM gmail_history_page_tokens WHERE connection_id = ?", (connection_id,))
                db.execute("""UPDATE gmail_history_connections
                           SET page_token = NULL, recovery_required = 1, revision = revision + 1
                           WHERE connection_id = ?""", (connection_id,))
                return SyncStatus.RECOVERY_REQUIRED

            db.executemany("""INSERT INTO gmail_history_candidates (connection_id, message_id) VALUES (?, ?)
                           ON CONFLICT(connection_id, message_id) DO NOTHING""",
                           ((connection_id, message_id) for message_id in batch.message_ids))
            if batch.continuation is not None:
                token = batch.continuation.page_token
                seen = db.execute("""INSERT INTO gmail_history_page_tokens (connection_id, token_hash) VALUES (?, ?)
                                   ON CONFLICT(connection_id, token_hash) DO NOTHING""", (connection_id, digest(token)))
                if seen.rowcount == 0:
                    raise InvalidHistoryResponse("Gmail repeated a previously saved page token")
                db.execute("""UPDATE gmail_history_connections SET page_token = ?, revision = revision + 1
                           WHERE connection_id = ?""", (token, connection_id))
                return SyncStatus.PARTIAL

            db.execute("UPDATE gmail_history_candidates SET ready = 1 WHERE connection_id = ? AND ready = 0",
                       (connection_id,))
            db.execute("DELETE FROM gmail_history_page_tokens WHERE connection_id = ?", (connection_id,))
            db.execute("""UPDATE gmail_history_connections SET cursor = ?, page_token = NULL, revision = revision + 1
                       WHERE connection_id = ?""", (batch.next_cursor, connection_id))
            return SyncStatus.COMPLETE
