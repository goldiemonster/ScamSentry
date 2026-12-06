import sqlite3
from dataclasses import replace

import pytest
from fastapi.testclient import TestClient

from app.ingestion import gmail_assessment
from app.ingestion.gmail_assessment import AssessmentStatus, GmailAssessmentWorker
from app.main import create_app
from test_gmail_application import GMAIL, authorize
from test_gmail_assessment import FixtureMailbox, candidate, fixture_metadata, stage
from test_gmail_sync import connected


def test_local_gmail_warnings_need_an_independent_opt_in(tmp_path):
    app = create_app(tmp_path / "scamsentry.sqlite3", rate=1000)
    headers = {"Authorization": "Bearer " + app.state.store.provision()}
    other = {"Authorization": "Bearer " + app.state.store.provision()}
    cycle = app.state.gmail_fixtures.cycle
    with TestClient(app, headers=headers) as client:
        authorize(client)
        assert client.get(GMAIL).json()["warning_consent"] is False
        assert client.put(GMAIL + "/warning-consent", json={"granted": True}).status_code == 403
        assert client.put(GMAIL + "/retention", json={"granted": True}).status_code == 200
        assert client.post(GMAIL + "/inject", json={"fixture": 0}).status_code == 200
        cycle()
        assert client.get(GMAIL + "/warnings").json() == []
        assert client.put(GMAIL + "/warning-consent", json={"granted": True}).status_code == 200
        assert client.get(GMAIL).json()["warning_consent"] is True
        assert client.get(GMAIL, headers=other).json()["warning_consent"] is False
        assert client.get(GMAIL + "/warnings").json() == []

        assert client.post(GMAIL + "/inject", json={"fixture": 1}).status_code == 200
        assert client.post(GMAIL + "/inject", json={"fixture": 0}).status_code == 200
        cycle()
        warnings = client.get(GMAIL + "/warnings").json()
        assert client.get(GMAIL).json()["warning_count"] == 2
        assert [(item["priority"], item["title"]) for item in warnings] == [
            ("P0", "Possible family impersonation"),
            ("P3", "Unable to assess"),
        ]
        assert "Send me money today" not in str(warnings)
        assert client.get(GMAIL + "/warnings", headers=other).json() == []
        assert client.get(GMAIL, headers=other).json()["warning_count"] == 0
        assert [item["source"] for item in client.get("/alerts").json()] == ["gmail_fixture", "gmail_fixture"]

        assert client.put(GMAIL + "/warning-consent", json={"granted": False}).status_code == 200
        assert client.get(GMAIL).json()["warning_consent"] is False
        assert client.get(GMAIL + "/warnings").json() == []
        assert len(client.get(GMAIL).json()["assessments"]) == 3


@pytest.mark.parametrize("withdraw", ["warning", "retention"])
def test_withdrawal_and_regrant_fence_an_inflight_warning(connected, monkeypatch, withdraw):
    store, history, _, account, connection_id = connected
    metadata = fixture_metadata(store)
    monkeypatch.setattr(history, "clock", lambda: metadata.received_at)
    worker = GmailAssessmentWorker(history)
    assert worker.retention.set_retention(account, True)
    worker.warnings.set_permission(account, True)
    stage(history, account)
    mailbox = FixtureMailbox(connection_id, replace(metadata, received_at=metadata.received_at + 1))
    original = gmail_assessment.assess

    def change_during_assessment(text):
        if withdraw == "retention":
            assert worker.retention.set_retention(account, False)
            assert worker.retention.set_retention(account, True)
        else:
            worker.warnings.set_permission(account, False)
        worker.warnings.set_permission(account, True)
        return original(text)

    monkeypatch.setattr(gmail_assessment, "assess", change_during_assessment)
    assert worker.work(account, mailbox).status == AssessmentStatus.ASSESSED
    assert worker.warnings.recent(account) == []
    assert len(worker.retention.recent(account)) == (1 if withdraw == "warning" else 0)


def test_warning_opt_in_does_not_backfill_an_earlier_fixture(connected, monkeypatch):
    store, history, _, account, connection_id = connected
    metadata = fixture_metadata(store)
    now = metadata.received_at - 0.5
    monkeypatch.setattr(history, "clock", lambda: now)
    worker = GmailAssessmentWorker(history)
    assert worker.retention.set_retention(account, True)
    stage(history, account)
    now = metadata.received_at
    worker.warnings.set_permission(account, True)
    outcome = worker.work(account, FixtureMailbox(connection_id, metadata))
    assert outcome.status == AssessmentStatus.ASSESSED
    assert len(worker.retention.recent(account)) == 1
    assert worker.warnings.recent(account) == []


def test_warning_write_failure_rolls_back_the_completion_and_summary(connected, monkeypatch):
    store, history, _, account, connection_id = connected
    metadata = fixture_metadata(store)
    monkeypatch.setattr(history, "clock", lambda: metadata.received_at)
    worker = GmailAssessmentWorker(history)
    assert worker.retention.set_retention(account, True)
    worker.warnings.set_permission(account, True)
    stage(history, account)
    with store.transaction() as db:
        db.execute("""CREATE TRIGGER fail_warning_write BEFORE INSERT ON gmail_fixture_warnings
                   BEGIN SELECT RAISE(ABORT, 'simulated warning write failure'); END""")
    mailbox = FixtureMailbox(connection_id, replace(metadata, received_at=metadata.received_at + 1))
    with pytest.raises(sqlite3.IntegrityError, match="simulated warning write failure"):
        worker.work(account, mailbox)
    assert candidate(store) == ("leased", 1)
    assert worker.retention.recent(account) == ()
    assert worker.warnings.recent(account) == []


def test_withdrawing_retention_deletes_gmail_warnings_and_requires_new_warning_consent(tmp_path):
    app = create_app(tmp_path / "scamsentry.sqlite3", rate=1000)
    headers = {"Authorization": "Bearer " + app.state.store.provision()}
    with TestClient(app, headers=headers) as client:
        authorize(client)
        assert client.put(GMAIL + "/retention", json={"granted": True}).status_code == 200
        assert client.put(GMAIL + "/warning-consent", json={"granted": True}).status_code == 200
        assert client.post(GMAIL + "/inject", json={"fixture": 0}).status_code == 200
        app.state.gmail_fixtures.cycle()
        assert len(client.get(GMAIL + "/warnings").json()) == 1

        assert client.put(GMAIL + "/retention", json={"granted": False}).status_code == 200
        assert client.get(GMAIL + "/warnings").json() == []
        with app.state.store.transaction(read_only=True) as db:
            assert db.execute("SELECT count(*) FROM gmail_fixture_warnings").fetchone()[0] == 0
        assert client.put(GMAIL + "/retention", json={"granted": True}).status_code == 200
        assert client.get(GMAIL).json()["warning_consent"] is False
        assert client.post(GMAIL + "/inject", json={"fixture": 0}).status_code == 200
        app.state.gmail_fixtures.cycle()
        assert client.get(GMAIL + "/warnings").json() == []
        assert len(client.get(GMAIL).json()["assessments"]) == 1
