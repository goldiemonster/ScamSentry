"""Assess ready Gmail IDs through a fixture-only mailbox interface."""

import math
import secrets
from dataclasses import dataclass
from enum import StrEnum
from sqlite3 import Connection
from typing import Protocol

from app.alerts.policy import decide
from app.detection.engine import assess
from app.providers.base import Revoked, TemporaryFailure, Unavailable

from .gmail_retention import GmailAssessmentRetention, RetentionGrant, RiskSummary
from .gmail_sync import GmailHistorySync
from .gmail_warnings import GmailFixtureWarnings, WarningGrant

LEASE_SECONDS = 30
MAX_ATTEMPTS = 4
MAX_TEXT_LENGTH = 10_000


@dataclass(frozen=True)
class FixtureMetadata:
    message_id: str
    received_at: float
    labels: frozenset[str]


@dataclass(frozen=True)
class FixtureMessage:
    metadata: FixtureMetadata
    text: str


class FixtureMailbox(Protocol):
    def metadata(self, connection_id: str, message_id: str) -> FixtureMetadata: ...
    def read_fixture(self, connection_id: str, message_id: str) -> FixtureMessage: ...


class AssessmentStatus(StrEnum):
    IDLE = "idle"
    ASSESSED = "assessed"
    SKIPPED = "skipped"
    RETRY = "retry"
    FAILED = "failed"
    SUPERSEDED = "superseded"
    REVOKED = "revoked"


@dataclass(frozen=True)
class AssessmentOutcome:
    status: AssessmentStatus
    summary: RiskSummary | None = None


@dataclass(frozen=True)
class _Job:
    account: str
    connection_id: str
    activated_at: float
    message_id: str
    lease_token: str
    attempts: int
    retention_grant: RetentionGrant | None
    warning_grant: WarningGrant | None

    def accepts(self, metadata: FixtureMetadata) -> bool:
        return (metadata.message_id == self.message_id and "INBOX" in metadata.labels
                and math.isfinite(metadata.received_at) and metadata.received_at > self.activated_at)


class GmailAssessmentWorker:
    def __init__(self, history: GmailHistorySync):
        self.history = history
        self.retention = GmailAssessmentRetention(history)
        self.warnings = GmailFixtureWarnings(self.retention)

    def _claim(self, account: str) -> _Job | None:
        with self.history.store.transaction() as db:
            now = self.history.clock()
            self.retention.purge_expired(db, now)
            self.warnings.purge_expired(db, now)
            connection = self.history.active_connection(db, account)
            if connection is None:
                return None
            connection_id = connection["connection_id"]
            db.execute("""UPDATE gmail_history_candidates SET state = 'failed', lease_token = NULL, lease_until = NULL
                       WHERE connection_id = ? AND state = 'leased' AND lease_until <= ? AND attempts >= ?""",
                       (connection_id, now, MAX_ATTEMPTS))
            candidate = db.execute("""SELECT message_id, attempts FROM gmail_history_candidates
                                    WHERE connection_id = ? AND ready = 1 AND attempts < ?
                                    AND ((state = 'pending' AND due_at <= ?) OR (state = 'leased' AND lease_until <= ?))
                                    ORDER BY due_at, message_id LIMIT 1""",
                                   (connection_id, MAX_ATTEMPTS, now, now)).fetchone()
            if candidate is None:
                return None
            token = secrets.token_hex(16)
            db.execute("""UPDATE gmail_history_candidates
                       SET state = 'leased', attempts = attempts + 1, lease_token = ?, lease_until = ?
                       WHERE connection_id = ? AND message_id = ?""",
                       (token, now + LEASE_SECONDS, connection_id, candidate["message_id"]))
            return _Job(account, connection_id, connection["activated_at"], candidate["message_id"], token,
                        candidate["attempts"] + 1, self.retention.active_grant(db, connection_id),
                        self.warnings.active_grant(db, connection_id))

    def _owns_lease(self, db: Connection, job: _Job) -> bool:
        connection = self.history.active_connection(db, job.account)
        if connection is None or connection["connection_id"] != job.connection_id:
            return False
        return db.execute("""SELECT 1 FROM gmail_history_candidates
                          WHERE connection_id = ? AND message_id = ? AND ready = 1 AND state = 'leased'
                          AND lease_token = ? AND lease_until > ?""",
                          (job.connection_id, job.message_id, job.lease_token, self.history.clock())).fetchone() is not None

    def _is_current(self, job: _Job) -> bool:
        with self.history.store.transaction(read_only=True) as db:
            return self._owns_lease(db, job)

    def _finish(self, job: _Job, status: AssessmentStatus, summary: RiskSummary | None = None,
                received_at: float | None = None, decision: tuple[str, str] | None = None) -> AssessmentOutcome:
        with self.history.store.transaction() as db:
            if not self._owns_lease(db, job):
                return AssessmentOutcome(AssessmentStatus.SUPERSEDED)
            if status == AssessmentStatus.REVOKED:
                db.execute("DELETE FROM gmail_history_connections WHERE connection_id = ?", (job.connection_id,))
            else:
                retry = status == AssessmentStatus.RETRY and job.attempts < MAX_ATTEMPTS
                if status == AssessmentStatus.RETRY and not retry:
                    status = AssessmentStatus.FAILED
                due_at = self.history.clock() + 2 ** job.attempts if retry else 0
                db.execute("""UPDATE gmail_history_candidates
                           SET state = ?, due_at = ?, lease_token = NULL, lease_until = NULL
                           WHERE connection_id = ? AND message_id = ?""",
                           ("pending" if retry else status.value, due_at, job.connection_id, job.message_id))
                if summary is not None and received_at is not None:
                    retained = self.retention.record_if_allowed(db, job.connection_id, job.retention_grant,
                                                                received_at, summary)
                    if retained and job.warning_grant is not None and decision is not None:
                        self.warnings.record_if_allowed(db, job.connection_id, job.warning_grant,
                                                        received_at, summary, decision)
        return AssessmentOutcome(status, summary)

    def work(self, account: str, mailbox: FixtureMailbox) -> AssessmentOutcome:
        job = self._claim(account)
        if job is None:
            return AssessmentOutcome(AssessmentStatus.IDLE)
        if not self._is_current(job):
            return AssessmentOutcome(AssessmentStatus.SUPERSEDED)

        try:
            metadata = mailbox.metadata(job.connection_id, job.message_id)
            if not job.accepts(metadata):
                return self._finish(job, AssessmentStatus.SKIPPED)
            if not self._is_current(job):
                return AssessmentOutcome(AssessmentStatus.SUPERSEDED)
            message = mailbox.read_fixture(job.connection_id, job.message_id)
        except TemporaryFailure:
            return self._finish(job, AssessmentStatus.RETRY)
        except Unavailable:
            return self._finish(job, AssessmentStatus.SKIPPED)
        except Revoked:
            return self._finish(job, AssessmentStatus.REVOKED)

        if not job.accepts(message.metadata) or len(message.text) > MAX_TEXT_LENGTH or not message.text.strip():
            return self._finish(job, AssessmentStatus.SKIPPED)
        if not self._is_current(job):
            return AssessmentOutcome(AssessmentStatus.SUPERSEDED)
        result = assess(message.text)
        summary = RiskSummary(job.message_id, result["risk_level"], result["assessment_status"], result["engine_version"])
        decision = decide(result) if job.warning_grant is not None else None
        return self._finish(job, AssessmentStatus.ASSESSED, summary,
                            min(metadata.received_at, message.metadata.received_at), decision)
