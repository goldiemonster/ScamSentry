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
        assert c.get("/health").status_code == 200


def test_expired_token(tmp_path):
    app = create_app(tmp_path / "expired.sqlite3")
    token = app.state.store.provision()
    with app.state.store.transaction() as db:
        db.execute("UPDATE accounts SET expires=0")
    with TestClient(app) as c:
        assert c.get("/consent", headers={"Authorization":"Bearer "+token}).status_code == 401
