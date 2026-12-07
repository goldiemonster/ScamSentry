from fastapi.testclient import TestClient

from app.main import create_app
from test_gmail_application import GMAIL, authorize


def gmail_warning(app, client):
    authorize(client)
    assert client.put(GMAIL + "/retention", json={"granted": True}).status_code == 200
    assert client.put(GMAIL + "/warning-consent", json={"granted": True}).status_code == 200
    assert client.post(GMAIL + "/inject", json={"fixture": 0}).status_code == 200
    app.state.gmail_fixtures.cycle()
    return "gmail-" + client.get(GMAIL + "/warnings").json()[0]["id"]


def legacy_warning(client):
    pending = client.post("/simulation/authorize", json={"scanning": True, "processing": True, "retain": True}).json()
    assert client.post("/simulation/callback", json={"state": pending["state"], "approved": True,
                                                     "scope": pending["scope"]}).status_code == 200
    assert client.put("/alerts/consent", json={"granted": True}).status_code == 200
    assert client.post("/simulation/inject", json={"fixture": 0}).status_code == 200
    assert client.post("/simulation/tick").status_code == 200
    return next(item["id"] for item in client.get("/alerts").json() if not item.get("source"))


def test_gmail_only_inbox_checks_ownership_and_acknowledges_once(tmp_path):
    app = create_app(tmp_path / "scamsentry.sqlite3", rate=1000)
    first = {"Authorization": "Bearer " + app.state.store.provision()}
    other = {"Authorization": "Bearer " + app.state.store.provision()}
    with TestClient(app, headers=first) as client:
        identifier = gmail_warning(app, client)
        path = "/alerts/" + identifier
        status = client.get("/alerts/summary").json()
        assert status["effective"] and not status["legacy_effective"]
        assert status["unread"] == status["total"] == 1
        assert status["pending"] == status["prompts"] == 0
        assert client.get(path, headers=other).status_code == 404
        assert client.post(path + "/acknowledge", headers=other).status_code == 404

        item = client.get(path).json()
        assert item["source"] == "gmail_fixture" and item["acknowledged"] is None
        assert client.post(path + "/remind", json={"minutes": 60}).status_code == 404
        assert client.post(path + "/feedback", json={"value": "suspicious"}).status_code == 404
        confirmed = client.post(path + "/acknowledge").json()["acknowledged"]
        assert confirmed is not None
        assert client.post(path + "/acknowledge").json()["acknowledged"] == confirmed
        assert client.get("/alerts/summary").json()["unread"] == 0


def test_mixed_pages_sort_together_and_gmail_revocation_preserves_legacy(tmp_path):
    app = create_app(tmp_path / "scamsentry.sqlite3", rate=1000)
    with TestClient(app, headers={"Authorization": "Bearer " + app.state.store.provision()}) as client:
        gmail_id = gmail_warning(app, client)
        legacy_id = legacy_warning(client)
        assert [item["id"] for item in client.get("/alerts?limit=1").json()] == [legacy_id]
        assert [item["id"] for item in client.get("/alerts?limit=1&offset=1").json()] == [gmail_id]
        assert client.get("/alerts?limit=1&offset=2").json() == []
        status = client.get("/alerts/summary").json()
        assert status["unread"] == status["total"] == 2
        assert status["gmail_fixture"] == {"effective": True, "total": 1, "unread": 1}
        page = client.get("/alerts/page?limit=1&offset=1").json()
        assert page["summary"] == status
        assert [item["id"] for item in page["items"]] == [gmail_id]

        assert client.put(GMAIL + "/retention", json={"granted": False}).status_code == 200
        assert client.get(GMAIL).json()["warning_count"] == 0
        page = client.get("/alerts/page").json()
        assert page["summary"]["gmail_fixture"]["total"] == 0
        assert [item["id"] for item in page["items"]] == [legacy_id]
        assert [item["id"] for item in client.get("/alerts").json()] == [legacy_id]
        assert client.get("/alerts/" + gmail_id).status_code == 404
        assert client.post("/alerts/" + gmail_id + "/acknowledge").status_code == 404
        assert client.post("/alerts/" + legacy_id + "/acknowledge").status_code == 200


def test_legacy_withdrawal_and_expiry_affect_only_the_relevant_source(tmp_path):
    app = create_app(tmp_path / "scamsentry.sqlite3", rate=1000)
    with TestClient(app, headers={"Authorization": "Bearer " + app.state.store.provision()}) as client:
        gmail_id = gmail_warning(app, client)
        legacy_warning(client)
        assert client.put("/alerts/consent", json={"granted": False}).status_code == 200
        assert [item["id"] for item in client.get("/alerts").json()] == [gmail_id]

        with app.state.store.transaction() as db:
            db.execute("UPDATE gmail_fixture_warnings SET expires_at = 0")
        assert client.get("/alerts").json() == []
        assert client.get("/alerts/summary").json()["total"] == 0
        assert client.get("/alerts/" + gmail_id).status_code == 404
        assert client.post("/alerts/" + gmail_id + "/acknowledge").status_code == 404
