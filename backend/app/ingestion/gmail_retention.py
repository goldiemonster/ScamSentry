"""Consent-controlled storage for minimal fixture assessment summaries."""

from dataclasses import dataclass
from sqlite3 import Connection

from .gmail_sync import GmailHistorySync

RETENTION_POLICY = "gmail-fixture-retention-v1"
RETENTION_SECONDS = 90 * 86400


@dataclass(frozen=True)
class RiskSummary:
    message_id: str
    risk_level: str
    assessment_status: str
    engine_version: str


@dataclass(frozen=True)
class RetentionGrant:
    generation: int
    granted_at: float


class GmailAssessmentRetention:
    def __init__(self, history: GmailHistorySync):
        self.history = history
        with history.store.transaction() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS gmail_retention_permissions (
                       connection_id TEXT PRIMARY KEY REFERENCES gmail_history_connections(connection_id) ON DELETE CASCADE,
                       granted INTEGER NOT NULL CHECK(granted IN (0, 1)), generation INTEGER NOT NULL,
                       policy TEXT NOT NULL, updated_at REAL NOT NULL)""")
            db.execute("""CREATE TABLE IF NOT EXISTS gmail_assessment_summaries (
                       connection_id TEXT NOT NULL, message_id TEXT NOT NULL, grant_generation INTEGER NOT NULL,
                       risk_level TEXT NOT NULL, assessment_status TEXT NOT NULL, engine_version TEXT NOT NULL,
                       created_at REAL NOT NULL, expires_at REAL NOT NULL,
                       PRIMARY KEY (connection_id, message_id),
                       FOREIGN KEY (connection_id, message_id) REFERENCES gmail_history_candidates(connection_id, message_id)
                       ON DELETE CASCADE)""")
            db.execute("CREATE INDEX IF NOT EXISTS gmail_summary_expiry ON gmail_assessment_summaries(expires_at)")

    def set_retention(self, account: str, granted: bool) -> bool:
        """Change an active fixture connection's retention opt-in."""
        if type(granted) is not bool:
            raise ValueError("Retention consent requires an explicit boolean")
        with self.history.store.transaction() as db:
            connection = self.history.active_connection(db, account)
            if connection is None:
                return False
            connection_id = connection["connection_id"]
            previous = db.execute("SELECT * FROM gmail_retention_permissions WHERE connection_id = ?",
                                  (connection_id,)).fetchone()
            if previous and previous["policy"] == RETENTION_POLICY and previous["granted"] == int(granted):
                return True
            db.execute("""INSERT INTO gmail_retention_permissions (connection_id, granted, generation, policy, updated_at)
                       VALUES (?, ?, 1, ?, ?) ON CONFLICT(connection_id) DO UPDATE SET granted = excluded.granted,
                       generation = gmail_retention_permissions.generation + 1,
                       policy = excluded.policy, updated_at = excluded.updated_at""",
                       (connection_id, int(granted), RETENTION_POLICY, self.history.clock()))
            if not granted or (previous and previous["policy"] != RETENTION_POLICY):
                db.execute("DELETE FROM gmail_assessment_summaries WHERE connection_id = ?", (connection_id,))
            return True

    def active_grant(self, db: Connection, connection_id: str) -> RetentionGrant | None:
        row = db.execute("""SELECT generation, updated_at FROM gmail_retention_permissions
                          WHERE connection_id = ? AND granted = 1 AND policy = ?""",
                         (connection_id, RETENTION_POLICY)).fetchone()
        return RetentionGrant(row["generation"], row["updated_at"]) if row else None

    def record_if_allowed(self, db: Connection, connection_id: str, admission: RetentionGrant | None,
                          received_at: float, summary: RiskSummary) -> bool:
        """Save a summary inside the transaction that completes an authorized lease."""
        if (admission is None or received_at <= admission.granted_at
                or self.active_grant(db, connection_id) != admission):
            return False
        now = self.history.clock()
        db.execute("""INSERT INTO gmail_assessment_summaries
                   (connection_id, message_id, grant_generation, risk_level, assessment_status, engine_version,
                    created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                   (connection_id, summary.message_id, admission.generation, summary.risk_level,
                    summary.assessment_status, summary.engine_version, now, now + RETENTION_SECONDS))
        return True

    def recent(self, account: str) -> tuple[RiskSummary, ...]:
        with self.history.store.transaction(read_only=True) as db:
            connection = self.history.active_connection(db, account)
            return self.summaries(db, connection["connection_id"]) if connection else ()

    def summaries(self, db: Connection, connection_id: str) -> tuple[RiskSummary, ...]:
        grant = self.active_grant(db, connection_id)
        if grant is None:
            return ()
        rows = db.execute("""SELECT message_id, risk_level, assessment_status, engine_version
                           FROM gmail_assessment_summaries WHERE connection_id = ? AND grant_generation = ?
                           AND expires_at > ? ORDER BY created_at DESC, message_id LIMIT 20""",
                          (connection_id, grant.generation, self.history.clock())).fetchall()
        return tuple(RiskSummary(*row) for row in rows)

    def purge_expired(self, db: Connection, now: float) -> None:
        db.execute("DELETE FROM gmail_assessment_summaries WHERE expires_at <= ?", (now,))
