import sqlite3
from dataclasses import replace

import pytest

from app.ingestion import gmail_assessment
from app.ingestion.gmail_assessment import AssessmentStatus, GmailAssessmentWorker
from app.ingestion.gmail_retention import RETENTION_SECONDS
from app.ingestion.gmail_sync import GmailHistorySync, SyncStatus
from app.security import Store
from test_gmail_assessment import MESSAGE_ID, FixtureMailbox, candidate, fixture_metadata, stage
from test_gmail_sync import connected, response, set_consent


def summary_count(store):
    with store.transaction(read_only=True) as db:
        return db.execute("SELECT count(*) FROM gmail_assessment_summaries").fetchone()[0]


def test_explicit_retention_is_durable_and_isolated(connected, monkeypatch):
    store, history, _, account, connection_id = connected
    activated_fixture = fixture_metadata(store)
    grant_time = activated_fixture.received_at + 1
    monkeypatch.setattr(history, "clock", lambda: grant_time)
    worker = GmailAssessmentWorker(history)
    mailbox = FixtureMailbox(connection_id, replace(activated_fixture, received_at=grant_time + 1))
    assert worker.retention.set_retention(account, True)
    stage(history, account)
    outcome = worker.work(account, mailbox)
    assert outcome.status == AssessmentStatus.ASSESSED
    assert summary_count(store) == 1

    reopened = GmailAssessmentWorker(GmailHistorySync(Store(store.path), clock=lambda: grant_time + 2))
    assert reopened.retention.recent(account) == (outcome.summary,)
    assert mailbox.text.encode() not in store.path.read_bytes()
    authorization = "Bearer " + store.provision()
    another = set_consent(store, authorization, True)
    assert not reopened.retention.set_retention(another, True)
    assert reopened.history.connect(another, "80") is not None
    assert reopened.retention.set_retention(another, True)
    assert reopened.retention.recent(another) == ()


@pytest.mark.parametrize("arrival", ["default-off", "before-grant", "at-grant"])
def test_no_backfill_after_retention_opt_in(connected, monkeypatch, arrival):
    store, history, _, account, connection_id = connected
    metadata = fixture_metadata(store)
    grant_time = metadata.received_at if arrival == "at-grant" else metadata.received_at + 1
    monkeypatch.setattr(history, "clock", lambda: grant_time)
    worker = GmailAssessmentWorker(history)
    if arrival != "default-off":
        assert worker.retention.set_retention(account, True)
    stage(history, account)

    assert worker.work(account, FixtureMailbox(connection_id, metadata)).status == AssessmentStatus.ASSESSED
    assert worker.retention.recent(account) == ()
    assert summary_count(store) == 0


def test_withdrawal_purges_summaries_and_regrant_cannot_save_an_older_job(connected, monkeypatch):
    store, history, _, account, connection_id = connected
    metadata = fixture_metadata(store)
    now = metadata.received_at + 1
    monkeypatch.setattr(history, "clock", lambda: now)
    worker = GmailAssessmentWorker(history)
    assert worker.retention.set_retention(account, True)
    stage(history, account)
    assert worker.work(account, FixtureMailbox(connection_id, replace(metadata, received_at=now + 1))).summary
    assert summary_count(store) == 1

    another_id = "later-fixture"
    assert history.sync(account, lambda *_: response("110", another_id)) == SyncStatus.COMPLETE
    later = replace(metadata, message_id=another_id, received_at=now + 1)
    detector = gmail_assessment.assess

    def change_consent_during_assessment(text):
        assert worker.retention.set_retention(account, False)
        assert worker.retention.recent(account) == ()
        assert summary_count(store) == 0
        assert worker.retention.set_retention(account, True)
        return detector(text)

    monkeypatch.setattr(gmail_assessment, "assess", change_consent_during_assessment)
    outcome = worker.work(account, FixtureMailbox(connection_id, later, requested_id=another_id))
    assert outcome.status == AssessmentStatus.ASSESSED
    assert outcome.summary.message_id == another_id
    assert summary_count(store) == 0


def test_repeated_opt_in_keeps_the_original_time_boundary(connected, monkeypatch):
    store, history, _, account, connection_id = connected
    metadata = fixture_metadata(store)
    now = metadata.received_at
    monkeypatch.setattr(history, "clock", lambda: now)
    worker = GmailAssessmentWorker(history)
    assert worker.retention.set_retention(account, True)
    metadata = replace(metadata, received_at=now + 1)
    now += 2
    assert worker.retention.set_retention(account, True)
    stage(history, account)
    outcome = worker.work(account, FixtureMailbox(connection_id, metadata))
    assert worker.retention.recent(account) == (outcome.summary,)


def test_storage_failure_rolls_back_candidate_completion(connected, monkeypatch):
    store, history, _, account, connection_id = connected
    metadata = fixture_metadata(store)
    now = metadata.received_at
    monkeypatch.setattr(history, "clock", lambda: now)
    worker = GmailAssessmentWorker(history)
    assert worker.retention.set_retention(account, True)
    stage(history, account)
    with store.transaction() as db:
        db.execute("""CREATE TRIGGER fail_summary_write BEFORE INSERT ON gmail_assessment_summaries
                   BEGIN SELECT RAISE(ABORT, 'simulated summary write failure'); END""")
    mailbox = FixtureMailbox(connection_id, replace(metadata, received_at=now + 1))
    with pytest.raises(sqlite3.IntegrityError, match="simulated summary write failure"):
        worker.work(account, mailbox)
    assert candidate(store) == ("leased", 1)
    assert summary_count(store) == 0

    with store.transaction() as db:
        db.execute("DROP TRIGGER fail_summary_write")
    now += gmail_assessment.LEASE_SECONDS + 1
    outcome = worker.work(account, mailbox)
    assert candidate(store) == ("assessed", 2)
    assert worker.retention.recent(account) == (outcome.summary,)


@pytest.mark.parametrize("remove", ["expiry", "consent", "disconnect"])
def test_summary_lifetime_and_cascade(connected, monkeypatch, remove):
    store, history, authorization, account, connection_id = connected
    metadata = fixture_metadata(store)
    now = metadata.received_at
    monkeypatch.setattr(history, "clock", lambda: now)
    worker = GmailAssessmentWorker(history)
    assert worker.retention.set_retention(account, True)
    stage(history, account)
    mailbox = FixtureMailbox(connection_id, replace(metadata, received_at=now + 1))
    outcome = worker.work(account, mailbox)
    assert worker.retention.recent(account) == (outcome.summary,)

    if remove == "expiry":
        with store.transaction() as db:
            db.execute("UPDATE accounts SET expires = ? WHERE id = ?", (now + RETENTION_SECONDS + 1, account))
        now += RETENTION_SECONDS
        assert worker.retention.recent(account) == ()
        assert worker.work(account, mailbox).status == AssessmentStatus.IDLE
    elif remove == "consent":
        set_consent(store, authorization, False)
    else:
        history.disconnect(account)

    assert worker.retention.recent(account) == ()
    assert summary_count(store) == 0
