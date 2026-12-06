from dataclasses import replace

import pytest

from app.ingestion import gmail_assessment
from app.ingestion.gmail_assessment import AssessmentStatus, FixtureMessage, FixtureMetadata, GmailAssessmentWorker
from app.ingestion.gmail_sync import GmailHistorySync, SyncStatus
from app.providers.base import Revoked, TemporaryFailure, Unavailable
from app.providers.simulated import FIXTURES
from app.security import Store
from test_gmail_sync import connected, response, set_consent

MESSAGE_ID = "fixture-message"


class FixtureMailbox:
    def __init__(self, connection_id, metadata, text=FIXTURES[0], requested_id=MESSAGE_ID):
        self.connection_id = connection_id
        self.current_metadata = metadata
        self.text = text
        self.requested_id = requested_id
        self.lookups = 0
        self.reads = 0

    def metadata(self, connection_id, message_id):
        assert (connection_id, message_id) == (self.connection_id, self.requested_id)
        self.lookups += 1
        return self.current_metadata

    def read_fixture(self, connection_id, message_id):
        assert (connection_id, message_id) == (self.connection_id, self.requested_id)
        self.reads += 1
        return FixtureMessage(self.current_metadata, self.text)


def fixture_metadata(store):
    with store.transaction(read_only=True) as db:
        activated = db.execute("SELECT activated_at FROM gmail_history_connections").fetchone()[0]
    return FixtureMetadata(MESSAGE_ID, activated + 1, frozenset({"INBOX"}))


def stage(history, account):
    assert history.sync(account, lambda *_: response("100", MESSAGE_ID)) == SyncStatus.COMPLETE


def candidate(store):
    with store.transaction(read_only=True) as db:
        return tuple(db.execute("SELECT state, attempts FROM gmail_history_candidates").fetchone())


def test_only_completed_pages_are_assessed_and_replay_does_not_reprocess(connected):
    store, history, _, account, connection_id = connected
    mailbox = FixtureMailbox(connection_id, fixture_metadata(store))
    worker = GmailAssessmentWorker(history)
    assert history.sync(account, lambda *_: response("100", MESSAGE_ID, token="next")) == SyncStatus.PARTIAL
    assert worker.work(account, mailbox).status == AssessmentStatus.IDLE
    assert mailbox.lookups == mailbox.reads == 0

    reopened = GmailHistorySync(Store(store.path))
    stage(reopened, account)
    worker = GmailAssessmentWorker(reopened)
    outcome = worker.work(account, mailbox)
    assert outcome.status == AssessmentStatus.ASSESSED
    assert outcome.summary.message_id == MESSAGE_ID
    assert outcome.summary.risk_level == "high"
    assert outcome.summary.engine_version == "rules-v2e-directed"
    assert candidate(store) == ("assessed", 1)
    assert reopened.sync(account, lambda *_: response("120", MESSAGE_ID)) == SyncStatus.COMPLETE
    assert worker.work(account, mailbox).status == AssessmentStatus.IDLE
    assert mailbox.lookups == mailbox.reads == 1
    assert mailbox.text.encode() not in store.path.read_bytes()
    assert b"rules-v2e-directed" not in store.path.read_bytes()


@pytest.mark.parametrize("changes", [
    {"labels": frozenset({"ARCHIVED"})},
    {"received_at": 0},
    {"received_at": float("nan")},
    {"message_id": "a-different-message"},
])
def test_ineligible_metadata_skips_fixture_text(connected, changes):
    store, history, _, account, connection_id = connected
    stage(history, account)
    mailbox = FixtureMailbox(connection_id, replace(fixture_metadata(store), **changes))
    assert GmailAssessmentWorker(history).work(account, mailbox).status == AssessmentStatus.SKIPPED
    assert mailbox.lookups == 1 and mailbox.reads == 0
    assert candidate(store) == ("skipped", 1)


def test_archive_during_retrieval_discards_returned_text(connected, monkeypatch):
    store, history, _, account, connection_id = connected
    stage(history, account)
    mailbox = FixtureMailbox(connection_id, fixture_metadata(store))

    def archived(*_):
        return FixtureMessage(replace(mailbox.current_metadata, labels=frozenset()), mailbox.text)

    monkeypatch.setattr(mailbox, "read_fixture", archived)
    monkeypatch.setattr(gmail_assessment, "assess", lambda *_: pytest.fail("Archived fixture must not be assessed"))
    assert GmailAssessmentWorker(history).work(account, mailbox).status == AssessmentStatus.SKIPPED


@pytest.mark.parametrize("text", [" ", "x" * (gmail_assessment.MAX_TEXT_LENGTH + 1)])
def test_blank_or_oversized_fixture_text_is_not_assessed(connected, monkeypatch, text):
    store, history, _, account, connection_id = connected
    stage(history, account)
    mailbox = FixtureMailbox(connection_id, fixture_metadata(store), text)
    monkeypatch.setattr(gmail_assessment, "assess", lambda *_: pytest.fail("Unexpected assessment"))
    assert GmailAssessmentWorker(history).work(account, mailbox).status == AssessmentStatus.SKIPPED


@pytest.mark.parametrize("withdraw_during", ["metadata", "read_fixture", "analysis"])
def test_withdrawal_stops_the_old_worker(connected, monkeypatch, withdraw_during):
    store, history, authorization, account, connection_id = connected
    stage(history, account)
    mailbox = FixtureMailbox(connection_id, fixture_metadata(store))

    def withdraw_after(operation):
        def run(*args):
            value = operation(*args)
            set_consent(store, authorization, False)
            set_consent(store, authorization, True)
            assert history.connect(account, "200") != connection_id
            return value
        return run

    if withdraw_during == "analysis":
        monkeypatch.setattr(gmail_assessment, "assess", withdraw_after(gmail_assessment.assess))
    else:
        monkeypatch.setattr(mailbox, withdraw_during, withdraw_after(getattr(mailbox, withdraw_during)))

    result = GmailAssessmentWorker(history).work(account, mailbox)
    assert result.status == AssessmentStatus.SUPERSEDED and result.summary is None
    assert mailbox.reads == (0 if withdraw_during == "metadata" else 1)
    with store.transaction(read_only=True) as db:
        assert db.execute("SELECT count(*) FROM gmail_history_candidates").fetchone()[0] == 0


def test_temporary_failures_back_off_and_stop_after_retry_budget(connected, monkeypatch):
    store, history, _, account, connection_id = connected
    stage(history, account)
    mailbox = FixtureMailbox(connection_id, fixture_metadata(store))
    worker = GmailAssessmentWorker(history)
    now = history.clock()
    monkeypatch.setattr(history, "clock", lambda: now)

    def temporarily_unavailable(*_):
        raise TemporaryFailure()

    monkeypatch.setattr(mailbox, "metadata", temporarily_unavailable)
    for attempt in range(1, gmail_assessment.MAX_ATTEMPTS):
        assert worker.work(account, mailbox).status == AssessmentStatus.RETRY
        assert candidate(store) == ("pending", attempt)
        assert worker.work(account, mailbox).status == AssessmentStatus.IDLE
        now += 2 ** attempt
    assert worker.work(account, mailbox).status == AssessmentStatus.FAILED
    assert candidate(store) == ("failed", gmail_assessment.MAX_ATTEMPTS)
    assert worker.work(account, mailbox).status == AssessmentStatus.IDLE


@pytest.mark.parametrize(("failure", "status"), [
    (Unavailable, AssessmentStatus.SKIPPED),
    (Revoked, AssessmentStatus.REVOKED),
])
def test_stale_or_revoked_fixture_is_terminal(connected, monkeypatch, failure, status):
    store, history, _, account, connection_id = connected
    stage(history, account)
    mailbox = FixtureMailbox(connection_id, fixture_metadata(store))

    def unavailable(*_):
        raise failure()

    monkeypatch.setattr(mailbox, "metadata", unavailable)
    worker = GmailAssessmentWorker(history)
    assert worker.work(account, mailbox).status == status
    assert worker.work(account, mailbox).status == AssessmentStatus.IDLE


def test_replacement_worker_can_reclaim_an_expired_lease(connected, monkeypatch):
    store, history, _, account, connection_id = connected
    stage(history, account)
    older = FixtureMailbox(connection_id, fixture_metadata(store))
    replacement = FixtureMailbox(connection_id, older.current_metadata)
    worker = GmailAssessmentWorker(history)
    now = history.clock()
    monkeypatch.setattr(history, "clock", lambda: now)
    read_fixture = older.read_fixture

    def return_after_replacement(*args):
        nonlocal now
        now += gmail_assessment.LEASE_SECONDS + 1
        assert worker.work(account, replacement).status == AssessmentStatus.ASSESSED
        return read_fixture(*args)

    monkeypatch.setattr(older, "read_fixture", return_after_replacement)
    result = worker.work(account, older)
    assert result.status == AssessmentStatus.SUPERSEDED and result.summary is None
    assert candidate(store) == ("assessed", 2)


def test_an_abandoned_final_attempt_is_marked_failed(connected):
    store, history, _, account, connection_id = connected
    stage(history, account)
    with store.transaction() as db:
        db.execute("""UPDATE gmail_history_candidates SET state = 'leased', attempts = ?, lease_token = 'old',
                   lease_until = ? WHERE connection_id = ?""",
                   (gmail_assessment.MAX_ATTEMPTS, history.clock() - 1, connection_id))
    mailbox = FixtureMailbox(connection_id, fixture_metadata(store))
    assert GmailAssessmentWorker(history).work(account, mailbox).status == AssessmentStatus.IDLE
    assert candidate(store) == ("failed", gmail_assessment.MAX_ATTEMPTS)
    assert mailbox.lookups == 0
