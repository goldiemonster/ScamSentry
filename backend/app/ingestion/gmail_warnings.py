"""Consent-bound local warnings for assessed Gmail fixtures."""

import secrets
from dataclasses import dataclass
from sqlite3 import Connection

from fastapi import HTTPException

from app.alerts.policy import DISCLAIMER, GUIDANCE, RECOVERY, VERSION

from .gmail_retention import GmailAssessmentRetention, RiskSummary

WARNING_CONSENT_POLICY = "gmail-fixture-warning-v1"
WARNING_LIFETIME = 30 * 86400
_VISIBLE_WARNINGS = """FROM gmail_fixture_warnings w JOIN gmail_assessment_summaries s
                       ON s.connection_id = w.connection_id AND s.message_id = w.message_id
                       WHERE w.connection_id = ? AND w.consent_generation = ?
                       AND w.expires_at > ? AND s.expires_at > ?"""
_WARNING_FIELDS = "w.id, w.priority, w.category, w.created_at, w.policy_version, w.acknowledged"


@dataclass(frozen=True)
class WarningGrant:
    generation: int
    granted_at: float


class GmailFixtureWarnings:
    def __init__(self, retention: GmailAssessmentRetention):
        self.retention = retention
        self.history = retention.history
        with self.history.store.transaction() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS gmail_warning_permissions (
                       connection_id TEXT PRIMARY KEY REFERENCES gmail_history_connections(connection_id) ON DELETE CASCADE,
                       granted INTEGER NOT NULL CHECK(granted IN (0, 1)), generation INTEGER NOT NULL,
                       retention_generation INTEGER, policy TEXT NOT NULL, updated_at REAL NOT NULL)""")
            db.execute("""CREATE TABLE IF NOT EXISTS gmail_fixture_warnings (
                       id TEXT PRIMARY KEY, connection_id TEXT NOT NULL, message_id TEXT NOT NULL,
                       consent_generation INTEGER NOT NULL, priority TEXT NOT NULL, category TEXT NOT NULL,
                       policy_version TEXT NOT NULL, created_at REAL NOT NULL, expires_at REAL NOT NULL,
                       UNIQUE (connection_id, message_id),
                       FOREIGN KEY (connection_id, message_id) REFERENCES gmail_assessment_summaries(connection_id, message_id)
                       ON DELETE CASCADE)""")
            db.execute("CREATE INDEX IF NOT EXISTS gmail_fixture_warning_expiry ON gmail_fixture_warnings(expires_at)")
            columns = {row["name"] for row in db.execute("PRAGMA table_info(gmail_fixture_warnings)")}
            if "acknowledged" not in columns:
                db.execute("ALTER TABLE gmail_fixture_warnings ADD COLUMN acknowledged REAL")

    def set_permission(self, account: str, granted: bool) -> None:
        with self.history.store.transaction() as db:
            connection = self.history.active_connection(db, account)
            if connection is None:
                raise HTTPException(409, "Synthetic Gmail connection is not active")
            connection_id = connection["connection_id"]
            retention = self.retention.active_grant(db, connection_id)
            if granted and retention is None:
                raise HTTPException(403, "Gmail summary retention consent required")
            previous = db.execute("SELECT * FROM gmail_warning_permissions WHERE connection_id = ?",
                                  (connection_id,)).fetchone()
            retention_generation = retention.generation if granted and retention else None
            if (previous and previous["granted"] == int(granted) and previous["policy"] == WARNING_CONSENT_POLICY
                    and previous["retention_generation"] == retention_generation):
                return
            db.execute("""INSERT INTO gmail_warning_permissions VALUES (?, ?, 1, ?, ?, ?)
                       ON CONFLICT(connection_id) DO UPDATE SET granted = excluded.granted,
                       generation = gmail_warning_permissions.generation + 1,
                       retention_generation = excluded.retention_generation, policy = excluded.policy,
                       updated_at = excluded.updated_at""",
                       (connection_id, int(granted), retention_generation, WARNING_CONSENT_POLICY, self.history.clock()))
            db.execute("DELETE FROM gmail_fixture_warnings WHERE connection_id = ?", (connection_id,))

    def active_grant(self, db: Connection, connection_id: str) -> WarningGrant | None:
        retention = self.retention.active_grant(db, connection_id)
        if retention is None:
            return None
        row = db.execute("""SELECT generation, updated_at FROM gmail_warning_permissions
                          WHERE connection_id = ? AND granted = 1 AND retention_generation = ? AND policy = ?""",
                         (connection_id, retention.generation, WARNING_CONSENT_POLICY)).fetchone()
        return WarningGrant(row["generation"], row["updated_at"]) if row else None

    def record_if_allowed(self, db: Connection, connection_id: str, admission: WarningGrant,
                          received_at: float, summary: RiskSummary, decision: tuple[str, str]) -> None:
        if received_at <= admission.granted_at or self.active_grant(db, connection_id) != admission:
            return
        priority, category = decision
        now = self.history.clock()
        db.execute("""INSERT INTO gmail_fixture_warnings
                   (id, connection_id, message_id, consent_generation, priority, category, policy_version, created_at, expires_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                   (secrets.token_hex(16), connection_id, summary.message_id, admission.generation,
                    priority, category, VERSION, now, now + WARNING_LIFETIME))

    def _visible_scope(self, db: Connection, account: str):
        connection = self.history.active_connection(db, account)
        if connection is None:
            return None
        connection_id = connection["connection_id"]
        grant = self.active_grant(db, connection_id)
        if grant is None:
            return None
        now = self.history.clock()
        return connection_id, grant.generation, now, now

    def counts(self, db: Connection, account: str) -> tuple[bool, int, int]:
        scope = self._visible_scope(db, account)
        if scope is None:
            return False, 0, 0
        total, unread = db.execute(f"SELECT count(*), count(*) FILTER (WHERE w.acknowledged IS NULL) {_VISIBLE_WARNINGS}",
                                   scope).fetchone()
        return True, total, unread

    def visible_rows(self, db: Connection, account: str, limit: int):
        scope = self._visible_scope(db, account)
        if scope is None:
            return []
        return db.execute(f"""SELECT {_WARNING_FIELDS} {_VISIBLE_WARNINGS}
                          ORDER BY w.priority, w.created_at DESC, w.id LIMIT ?""", (*scope, limit)).fetchall()

    def details(self, db: Connection, account: str, identifier: str):
        scope = self._visible_scope(db, account)
        if scope is None:
            return None
        return db.execute(f"SELECT {_WARNING_FIELDS} {_VISIBLE_WARNINGS} AND w.id = ?", (*scope, identifier)).fetchone()

    def acknowledge(self, db: Connection, account: str, identifier: str):
        if self.details(db, account, identifier) is None:
            return None
        db.execute("UPDATE gmail_fixture_warnings SET acknowledged = COALESCE(acknowledged, ?) WHERE id = ?",
                   (self.history.clock(), identifier))
        return self.details(db, account, identifier)

    @staticmethod
    def _guidance(row) -> dict:
        title, guidance = GUIDANCE[row["category"]]
        return {"title": title, "guidance": guidance, "disclaimer": DISCLAIMER}

    def inbox_item(self, row) -> dict:
        return {**self._guidance(row), "id": "gmail-" + row["id"], "source": "gmail_fixture",
                "priority": row["priority"], "category": row["category"], "created": row["created_at"],
                "acknowledged": row["acknowledged"], "policy_version": row["policy_version"], "recovery": RECOVERY,
                "delivery_status": "manual", "feedback": None, "reminder_count": 0, "batch": None, "scheduled": None}

    def recent(self, account: str) -> list[dict]:
        with self.history.store.transaction(read_only=True) as db:
            return [dict(row, **self._guidance(row)) for row in self.visible_rows(db, account, 20)]

    def purge_expired(self, db: Connection, now: float) -> None:
        db.execute("DELETE FROM gmail_fixture_warnings WHERE expires_at <= ?", (now,))
