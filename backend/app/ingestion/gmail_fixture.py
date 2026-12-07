"""Application cycle for a durable, local Gmail-shaped fixture mailbox."""

from sqlite3 import Connection, Row

from app.providers.base import TemporaryFailure, Unavailable
from app.providers.simulated import FIXTURES
from app.security import CONSENT_VERSION, Store

from .gmail_assessment import AssessmentStatus, FixtureMessage, FixtureMetadata, GmailAssessmentWorker
from .gmail_sync import GmailHistorySync

FIXTURE_CAP = 1000
HISTORY_WINDOW = 200
PAGE_OF_ACCOUNTS = 20
JOBS_PER_ACCOUNT = 20


class GmailFixtureMailbox:
    def __init__(self, history: GmailHistorySync):
        self.history = history
        with history.store.transaction() as db:
            db.execute(f"""CREATE TABLE IF NOT EXISTS gmail_fixtures (
                       connection_id TEXT NOT NULL REFERENCES gmail_history_connections(connection_id) ON DELETE CASCADE,
                       seq INTEGER NOT NULL, received_at REAL NOT NULL, inbox INTEGER NOT NULL CHECK(inbox IN (0, 1)),
                       fixture INTEGER NOT NULL CHECK(fixture >= 0 AND fixture < {len(FIXTURES)}),
                       PRIMARY KEY (connection_id, seq))""")

    def inject(self, account: str, fixture: int, inbox: bool) -> None:
        if type(fixture) is not int or not 0 <= fixture < len(FIXTURES):
            raise ValueError("Invalid synthetic fixture")
        with self.history.store.transaction() as db:
            connection = self.history.active_connection(db, account)
            if connection is None:
                raise Unavailable()
            connection_id = connection["connection_id"]
            newest = self.checkpoint(db, connection_id)
            if newest >= FIXTURE_CAP:
                raise TemporaryFailure()
            db.execute("INSERT INTO gmail_fixtures VALUES (?, ?, ?, ?, ?)",
                       (connection_id, newest + 1, self.history.clock(), int(inbox), fixture))

    def checkpoint(self, db: Connection, connection_id: str) -> int:
        return db.execute("SELECT coalesce(max(seq), 0) FROM gmail_fixtures WHERE connection_id = ?",
                          (connection_id,)).fetchone()[0]

    def history_page(self, connection_id: str, params: dict[str, str | int]) -> tuple[int, object]:
        """Page a stable sequence range and leave newer fixtures for the next scan."""
        try:
            start = int(params["startHistoryId"])
            limit = int(params["maxResults"])
            token = params.get("pageToken")
            continuation = tuple(map(int, str(token).split("/"))) if token is not None else None
        except (TypeError, ValueError):
            return 400, {}
        if not 1 <= limit <= FIXTURE_CAP or (continuation is not None and len(continuation) != 2):
            return 400, {}

        with self.history.store.transaction(read_only=True) as db:
            newest = self.checkpoint(db, connection_id)
            after, through = continuation if continuation is not None else (start, newest)
            if not max(0, newest - HISTORY_WINDOW) <= start <= after <= through <= newest:
                return 404, {}
            rows = db.execute("""SELECT seq FROM gmail_fixtures WHERE connection_id = ? AND inbox = 1
                               AND seq > ? AND seq <= ? ORDER BY seq LIMIT ?""",
                              (connection_id, after, through, limit + 1)).fetchall()

        page = {"historyId": str(through), "history": [
            {"messagesAdded": [{"message": {"id": f"fixture-{row['seq']}"}}]} for row in rows[:limit]
        ]}
        if len(rows) > limit:
            page["nextPageToken"] = f"{rows[limit - 1]['seq']}/{through}"
        return 200, page

    def _fixture(self, connection_id: str, message_id: str) -> Row:
        prefix, _, seq = message_id.partition("-")
        if prefix != "fixture" or not seq.isascii() or not seq.isdecimal() or len(seq) > len(str(FIXTURE_CAP)):
            raise Unavailable()
        with self.history.store.transaction(read_only=True) as db:
            row = db.execute("""SELECT received_at, inbox, fixture FROM gmail_fixtures
                              WHERE connection_id = ? AND seq = ?""", (connection_id, int(seq))).fetchone()
        if row is None:
            raise Unavailable()
        return row

    @staticmethod
    def _metadata(row: Row, message_id: str) -> FixtureMetadata:
        labels = frozenset({"INBOX"}) if row["inbox"] else frozenset()
        return FixtureMetadata(message_id, row["received_at"], labels)

    def metadata(self, connection_id: str, message_id: str) -> FixtureMetadata:
        return self._metadata(self._fixture(connection_id, message_id), message_id)

    def read_fixture(self, connection_id: str, message_id: str) -> FixtureMessage:
        row = self._fixture(connection_id, message_id)
        return FixtureMessage(self._metadata(row, message_id), FIXTURES[row["fixture"]])


class GmailFixtureIngestion:
    def __init__(self, store: Store, clock):
        self.history = GmailHistorySync(store, clock)
        self.mailbox = GmailFixtureMailbox(self.history)
        self.worker = GmailAssessmentWorker(self.history)
        self.cycle_errors = 0

    def cycle(self, after: str = "") -> str:
        with self.history.store.transaction(read_only=True) as db:
            accounts = [row[0] for row in db.execute("""SELECT c.account FROM gmail_history_connections c
                        JOIN accounts a ON a.id = c.account WHERE c.account > ? AND a.expires > ?
                        AND a.consent = 1 AND a.consent_version = ? ORDER BY c.account LIMIT ?""",
                        (after, self.history.clock(), CONSENT_VERSION, PAGE_OF_ACCOUNTS))]

        for account in accounts:
            try:
                self.history.sync(account, self.mailbox.history_page)
            except Exception:
                self.cycle_errors += 1
            try:
                for _ in range(JOBS_PER_ACCOUNT):
                    outcome = self.worker.work(account, self.mailbox)
                    if outcome.status in (AssessmentStatus.IDLE, AssessmentStatus.SUPERSEDED, AssessmentStatus.REVOKED):
                        break
            except Exception:
                self.cycle_errors += 1
        return accounts[-1] if accounts else ""

    def status(self, db: Connection, account: str) -> dict:
        connection = self.history.active_connection(db, account)
        if connection is None:
            return {"connected": False, "retention": False, "warning_consent": False, "warning_count": 0, "recovery_required": False,
                    "recovery_ticket": None, "coverage_gap": False,
                    "sync_pending": False, "jobs": {}, "assessments": []}
        connection_id = connection["connection_id"]
        grant = self.worker.retention.active_grant(db, connection_id)
        warning_consent, warning_count, _ = self.worker.warnings.counts(db, account)
        needs_recovery = bool(connection["recovery_required"])
        jobs = dict(db.execute("""SELECT CASE WHEN ready = 0 THEN 'staged' ELSE state END, count(*)
                               FROM gmail_history_candidates WHERE connection_id = ? GROUP BY 1""", (connection_id,)))
        return {"connected": True, "retention": grant is not None,
                "warning_consent": warning_consent, "warning_count": warning_count,
                "recovery_required": needs_recovery,
                "recovery_ticket": self.history.recovery_ticket(connection_id, connection["revision"]) if needs_recovery else None,
                "coverage_gap": needs_recovery or connection["recovered_revision"] is not None,
                "sync_pending": self.mailbox.checkpoint(db, connection_id) > int(connection["cursor"]), "jobs": jobs,
                "assessments": self.worker.retention.summaries(db, connection_id)}

    def recover(self, account: str, ticket: str) -> bool:
        return self.history.recover(account, ticket, self.mailbox.checkpoint)
