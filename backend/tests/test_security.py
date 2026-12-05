from fastapi.testclient import TestClient
from app.main import create_app


def test_auth_consent_isolation_and_deletion(tmp_path):
    app = create_app(tmp_path / "test.sqlite3")
    a, b = app.state.store.provision(), app.state.store.provision()
    with TestClient(app) as c:
        payload = {"text": "synthetic urgent"}
        assert c.post("/analyze", json=payload).status_code == 401
        assert c.get("/consent").status_code == 401
        c.headers["Authorization"] = "Bearer invalid"
        assert c.post("/analyze", json=payload).status_code == 401
        c.headers["Authorization"] = "Bearer " + a
        assert c.post("/analyze", json=payload).status_code == 403
        assert c.put("/consent", json={"granted": True}).status_code == 200
        assert c.post("/analyze", json=payload).status_code == 200
        c.headers["Authorization"] = "Bearer " + b
        assert c.get("/consent").json() == {"granted": False}
        assert c.post("/analyze", json=payload).status_code == 403
        c.headers["Authorization"] = "Bearer " + a
        assert c.put("/consent", json={"granted": False}).status_code == 200
        assert c.post("/analyze", json=payload).status_code == 403
        assert c.delete("/account").status_code == 200
        assert c.get("/consent").status_code == 401
        c.headers["Authorization"] = "Bearer " + b
        assert c.get("/consent").status_code == 200


def test_privacy_and_limits(secured):
    marker = "SYNTHETIC_PRIVATE_MARKER"
    r = secured.post("/analyze", json={"text": marker * 500})
    assert r.status_code == 422 and marker not in r.text
    assert secured.post("/analyze", json={"text": "   "}).status_code == 422
    assert secured.post("/analyze", content=b"x"*65537).status_code == 413
    assert secured.post("/analyze", json={"text": marker}).headers["cache-control"] == "no-store"
    assert marker.encode() not in secured.app.state.store.path.read_bytes()


def test_rate_limit(tmp_path):
    with TestClient(create_app(tmp_path / "rate.sqlite3", rate=2)) as c:
        assert c.get("/consent").status_code == 401
        assert c.get("/consent").status_code == 401
        assert c.get("/consent").status_code == 429
        assert c.get("/health").status_code == 429


def test_expired_token(tmp_path):
    app = create_app(tmp_path / "expired.sqlite3")
    token = app.state.store.provision()
    with app.state.store.transaction() as db:
        db.execute("UPDATE accounts SET expires=0")
    with TestClient(app) as c:
        assert c.get("/consent", headers={"Authorization":"Bearer "+token}).status_code == 401


def test_consent_audit_and_policy_version(tmp_path):
    from app.security import CONSENT_VERSION
    app = create_app(tmp_path / "audit.sqlite3")
    token = app.state.store.provision()
    with TestClient(app, headers={"Authorization": "Bearer " + token}) as c:
        assert c.put("/consent", json={"granted": "true"}).status_code == 422
        assert c.put("/consent", json={"granted": True, "account_id": "another"}).status_code == 422
        assert c.put("/consent", json={"granted": True}).status_code == 200
        assert c.put("/consent", json={"granted": True}).status_code == 200
        with app.state.store.transaction() as db:
            events = db.execute("SELECT granted,policy_version FROM consent_events").fetchall()
            assert [tuple(r) for r in events] == [(1, CONSENT_VERSION)]
            db.execute("UPDATE accounts SET consent_version='obsolete'")
        assert c.get("/consent").json() == {"granted": False}
        assert c.post("/analyze", json={"text": "synthetic"}).status_code == 403
        assert c.put("/consent", json={"granted": False}).status_code == 200
        with app.state.store.transaction() as db:
            assert db.execute("SELECT count(*) FROM consent_events").fetchone()[0] == 2
        assert c.delete("/account").status_code == 200
        with app.state.store.transaction() as db:
            assert db.execute("SELECT count(*) FROM consent_events").fetchone()[0] == 0


def test_expiry_cleanup_and_token_hash(tmp_path):
    app = create_app(tmp_path / "purge.sqlite3")
    token = app.state.store.provision()
    assert token.encode() not in app.state.store.path.read_bytes()
    with TestClient(app, headers={"Authorization": "Bearer " + token}) as c:
        assert c.put("/consent", json={"granted": True}).status_code == 200
    with app.state.store.transaction() as db:
        db.execute("UPDATE accounts SET expires=0")
    assert app.state.store.purge_expired() == 1
    with app.state.store.transaction() as db:
        assert db.execute("SELECT count(*) FROM consent_events").fetchone()[0] == 0
    assert app.state.store.purge_expired() == 0


def test_generic_database_failure(secured, monkeypatch):
    import sqlite3
    from contextlib import contextmanager

    @contextmanager
    def broken(**kwargs):
        raise sqlite3.OperationalError("SYNTHETIC_INTERNAL_MARKER")
        yield

    monkeypatch.setattr(secured.app.state.store, "transaction", broken)
    response = secured.get("/consent")
    assert response.status_code == 503
    assert "SYNTHETIC_INTERNAL_MARKER" not in response.text
    assert response.headers["cache-control"] == "no-store"


def test_no_public_schema_and_bearer_challenge(tmp_path):
    with TestClient(create_app(tmp_path / "schema.sqlite3")) as c:
        assert c.get("/openapi.json").status_code == 404
        assert c.get("/docs").status_code == 404
        for token in ["", "Bearer invalid", "Bearer " + "a" * 43]:
            r = c.get("/consent", headers={"Authorization": token})
            assert r.status_code == 401
            assert r.headers["www-authenticate"] == "Bearer"
            assert r.headers["cache-control"] == "no-store"
