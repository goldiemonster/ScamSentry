import time
from concurrent.futures import ThreadPoolExecutor
from threading import Event

from fastapi.testclient import TestClient

from app.main import create_app
from app.providers.base import TemporaryFailure

GMAIL = "/simulation/gmail"


def authorize(client, headers=None):
    assert client.put("/consent", json={"granted": True}, headers=headers).status_code == 200
    assert client.post(GMAIL + "/connect", json={"scanning": True, "processing": True}, headers=headers).status_code == 200


def test_scheduler_assesses_queued_fixtures_after_application_restart(tmp_path):
    path = tmp_path / "scamsentry.sqlite3"
    first = create_app(path, rate=1000)
    headers = {"Authorization": "Bearer " + first.state.store.provision()}
    with TestClient(first, headers=headers) as client:
        authorize(client)
        assert client.put(GMAIL + "/retention", json={"granted": True}).status_code == 200
        assert client.post(GMAIL + "/inject", json={"fixture": 0}).status_code == 200
        assert client.post(GMAIL + "/inject", json={"fixture": 1, "inbox": False}).status_code == 200
        dashboard = client.get(GMAIL).json()
        assert dashboard["sync_pending"] and dashboard["jobs"] == {}

    reopened = create_app(path, rate=1000, scheduler_interval=0.02)
    with TestClient(reopened, headers=headers) as client:
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            dashboard = client.get(GMAIL).json()
            if dashboard["jobs"] == {"assessed": 1}:
                break
            time.sleep(0.02)
        assert not dashboard["sync_pending"]
        assert dashboard["jobs"] == {"assessed": 1}
        assert [(item["message_id"], item["risk_level"]) for item in dashboard["assessments"]] == [("fixture-1", "high")]
        assert client.get("/simulation").json()["status"] == "disconnected"
        assert client.get("/alerts").json() == []

        assert client.put("/consent", json={"granted": False}).status_code == 200
        assert client.get(GMAIL).json()["connected"] is False
        with reopened.state.store.transaction(read_only=True) as db:
            assert db.execute("SELECT count(*) FROM gmail_fixtures").fetchone()[0] == 0
            assert db.execute("SELECT count(*) FROM gmail_assessment_summaries").fetchone()[0] == 0
    assert not reopened.state.scheduler.thread.is_alive()
    assert b"Send me money today" not in path.read_bytes()


def test_local_gmail_routes_require_consent_and_accept_only_fixture_inputs(tmp_path, monkeypatch):
    app = create_app(tmp_path / "scamsentry.sqlite3")
    first = {"Authorization": "Bearer " + app.state.store.provision()}
    second = {"Authorization": "Bearer " + app.state.store.provision()}
    connect = {"scanning": True, "processing": True}
    with TestClient(app) as client:
        assert client.get(GMAIL).status_code == 401
        assert client.post(GMAIL + "/connect", json=connect, headers=first).status_code == 403
        assert client.put("/consent", json={"granted": True}, headers=first).status_code == 200
        assert client.post(GMAIL + "/connect", json={**connect, "processing": False}, headers=first).status_code == 403
        assert client.post(GMAIL + "/connect", json=connect, headers=first).status_code == 200
        assert client.post(GMAIL + "/connect", json=connect, headers=first).status_code == 409
        assert client.get(GMAIL, headers=first).json()["retention"] is False
        assert client.get(GMAIL, headers=second).json()["connected"] is False
        assert client.put(GMAIL + "/retention", json={"granted": True}, headers=second).status_code == 409
        assert client.post(GMAIL + "/inject", json={"fixture": 0, "text": "unsupported"}, headers=first).status_code == 422
        assert client.post(GMAIL + "/inject", json={"fixture": 0}, headers=second).status_code == 409
        monkeypatch.setattr("app.ingestion.gmail_fixture.FIXTURE_CAP", 1)
        assert client.post(GMAIL + "/inject", json={"fixture": 0}, headers=first).status_code == 200
        assert client.post(GMAIL + "/inject", json={"fixture": 0}, headers=first).status_code == 429
        assert client.delete(GMAIL, headers=first).status_code == 200
        assert client.get(GMAIL, headers=first).json()["connected"] is False


def test_fixture_paging_uses_a_stable_upper_bound(tmp_path):
    app = create_app(tmp_path / "scamsentry.sqlite3")
    with TestClient(app, headers={"Authorization": "Bearer " + app.state.store.provision()}) as client:
        authorize(client)
        provider = app.state.gmail_fixtures.mailbox
        for inbox in [True, False, True]:
            assert client.post(GMAIL + "/inject", json={"fixture": 0, "inbox": inbox}).status_code == 200
        with app.state.store.transaction(read_only=True) as db:
            connection = db.execute("SELECT connection_id FROM gmail_history_connections").fetchone()[0]
        params = {"startHistoryId": "0", "maxResults": 1}
        status, first = provider.history_page(connection, params)
        assert status == 200 and first["historyId"] == "3" and first["nextPageToken"] == "1/3"
        assert client.post(GMAIL + "/inject", json={"fixture": 0}).status_code == 200
        status, second = provider.history_page(connection, {**params, "pageToken": first["nextPageToken"]})
        assert status == 200 and second == {"historyId": "3", "history": [{"messagesAdded": [{"message": {"id": "fixture-3"}}]}]}
        _, subsequent = provider.history_page(connection, {**params, "startHistoryId": "3"})
        assert subsequent["historyId"] == "4"
        assert subsequent["history"][0]["messagesAdded"][0]["message"]["id"] == "fixture-4"


def test_expired_fixture_history_resumes_at_a_fresh_checkpoint(tmp_path, monkeypatch):
    monkeypatch.setattr("app.ingestion.gmail_fixture.HISTORY_WINDOW", 2)
    app = create_app(tmp_path / "scamsentry.sqlite3")
    service = app.state.gmail_fixtures
    other = {"Authorization": "Bearer " + app.state.store.provision()}
    with TestClient(app, headers={"Authorization": "Bearer " + app.state.store.provision()}) as client:
        authorize(client)
        assert client.put(GMAIL + "/retention", json={"granted": True}).status_code == 200
        assert client.put(GMAIL + "/warning-consent", json={"granted": True}).status_code == 200
        assert client.post(GMAIL + "/inject", json={"fixture": 0}).status_code == 200
        service.cycle()
        original_warnings = client.get(GMAIL + "/warnings").json()
        assert len(original_warnings) == 1

        for _ in range(3):
            assert client.post(GMAIL + "/inject", json={"fixture": 0}).status_code == 200
        service.cycle()
        blocked = client.get(GMAIL).json()
        assert blocked["coverage_gap"] and blocked["recovery_required"]
        assert blocked["jobs"] == {"assessed": 1}
        recovery = {"ticket": blocked["recovery_ticket"]}
        assert client.post(GMAIL + "/recover", json=recovery, headers=other).status_code == 409
        assert client.post(GMAIL + "/recover", json={"ticket": "0" * 64}).status_code == 409
        assert client.post(GMAIL + "/recover", json=recovery).status_code == 200
        resumed = client.get(GMAIL).json()
        assert resumed["coverage_gap"] and not resumed["recovery_required"] and not resumed["sync_pending"]
        assert resumed["recovery_ticket"] is None
        assert resumed["assessments"] == blocked["assessments"]
        assert client.get(GMAIL + "/warnings").json() == original_warnings

        assert client.post(GMAIL + "/inject", json={"fixture": 0}).status_code == 200
        assert client.post(GMAIL + "/inject", json={"fixture": 0}).status_code == 200
        with app.state.store.transaction() as db:
            db.execute("UPDATE gmail_fixtures SET received_at = (SELECT activated_at FROM gmail_history_connections) WHERE seq = 6")
        assert client.post(GMAIL + "/recover", json=recovery).status_code == 200
        service.cycle()
        assert client.post(GMAIL + "/recover", json=recovery).status_code == 200
        service.cycle()
        completed = client.get(GMAIL).json()
        assert completed["coverage_gap"] and not completed["sync_pending"]
        assert completed["jobs"] == {"assessed": 2, "skipped": 1}
        assert {item["message_id"] for item in completed["assessments"]} == {"fixture-1", "fixture-5"}
        assert len(client.get(GMAIL + "/warnings").json()) == 2


def test_recovery_waiting_on_consent_withdrawal_cannot_resume_a_replacement_connection(tmp_path, monkeypatch):
    monkeypatch.setattr("app.ingestion.gmail_fixture.HISTORY_WINDOW", 1)
    app = create_app(tmp_path / "scamsentry.sqlite3")
    service = app.state.gmail_fixtures
    entered, released = Event(), Event()
    recover = service.recover

    def delayed_recovery(account, ticket):
        entered.set()
        assert released.wait(5)
        return recover(account, ticket)

    monkeypatch.setattr(service, "recover", delayed_recovery)
    with TestClient(app, headers={"Authorization": "Bearer " + app.state.store.provision()}) as client:
        def expire_connection():
            authorize(client)
            for _ in range(2):
                assert client.post(GMAIL + "/inject", json={"fixture": 0}).status_code == 200
            service.cycle()
            return client.get(GMAIL).json()["recovery_ticket"]

        original = expire_connection()
        assert original
        with ThreadPoolExecutor(max_workers=1) as pool:
            attempt = pool.submit(client.post, GMAIL + "/recover", json={"ticket": original})
            try:
                assert entered.wait(5)
                assert client.put("/consent", json={"granted": False}).status_code == 200
                assert client.get(GMAIL).json()["connected"] is False
                replacement = expire_connection()
                assert replacement and replacement != original
            finally:
                released.set()
            assert attempt.result(timeout=5).status_code == 409

        still_blocked = client.get(GMAIL).json()
        assert still_blocked["recovery_ticket"] == replacement
        assert still_blocked["jobs"] == {} and still_blocked["assessments"] == []
        assert client.post(GMAIL + "/recover", json={"ticket": replacement}).status_code == 200


def test_gmail_cycle_processes_other_accounts_during_a_fixture_failure(tmp_path, monkeypatch):
    app = create_app(tmp_path / "scamsentry.sqlite3", rate=1000)
    fixture_service = app.state.gmail_fixtures
    headers = [{"Authorization": "Bearer " + app.state.store.provision()} for _ in range(2)]
    with TestClient(app) as client:
        for user_headers in headers:
            authorize(client, user_headers)
            assert client.post(GMAIL + "/inject", json={"fixture": 0}, headers=user_headers).status_code == 200
        with app.state.store.transaction(read_only=True) as db:
            first, second = db.execute("SELECT account, connection_id FROM gmail_history_connections ORDER BY account").fetchall()
        history_page = fixture_service.mailbox.history_page

        def fail_first(connection, params):
            if connection == first["connection_id"]:
                raise TemporaryFailure()
            return history_page(connection, params)

        monkeypatch.setattr(fixture_service.mailbox, "history_page", fail_first)
        assert fixture_service.cycle() == second["account"]
        assert fixture_service.cycle_errors == 1
        with app.state.store.transaction(read_only=True) as db:
            assert fixture_service.status(db, first["account"])["jobs"] == {}
            assert fixture_service.status(db, second["account"])["jobs"] == {"assessed": 1}
