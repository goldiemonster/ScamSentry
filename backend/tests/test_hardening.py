import os
import threading
from concurrent.futures import ThreadPoolExecutor

import pytest
from fastapi.testclient import TestClient

from app import main
from app.security import Store


def test_duplicate_authorization_rejected(secured):
    token = secured.headers["Authorization"]
    response = secured.post("/analyze", headers=[("Authorization", token),
                            ("Authorization", "Bearer invalid")], json={"text": "synthetic"})
    assert response.status_code == 400
    assert response.headers["cache-control"] == "no-store"


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
def test_insecure_directory_and_replaced_database(tmp_path):
    directory = tmp_path / "shared"
    directory.mkdir(mode=0o777)
    directory.chmod(0o777)
    with pytest.raises(PermissionError):
        Store(directory / "db.sqlite3")
    directory.chmod(0o700)
    store = Store(directory / "db.sqlite3")
    store.path.chmod(0o644)
    with pytest.raises(PermissionError):
        store.provision()
    store.path.chmod(0o600)
    target = directory / "other.sqlite3"
    store.path.rename(target)
    store.path.symlink_to(target)
    with pytest.raises(PermissionError):
        store.provision()


def test_revocation_serializes_with_analysis(tmp_path, monkeypatch):
    app = main.create_app(tmp_path / "race.sqlite3")
    token = app.state.store.provision()
    headers = {"Authorization": "Bearer " + token}
    entered = threading.Event()
    release = threading.Event()
    original = main.score_message

    def blocked(message):
        entered.set()
        assert release.wait(3)
        return original(message)

    monkeypatch.setattr(main, "score_message", blocked)
    with TestClient(app) as client, ThreadPoolExecutor(max_workers=2) as pool:
        assert client.put("/consent", headers=headers, json={"granted": True}).status_code == 200
        analysis = pool.submit(client.post, "/analyze", headers=headers, json={"text": "synthetic"})
        try:
            assert entered.wait(2)
            revoke = pool.submit(client.put, "/consent", headers=headers, json={"granted": False})
        finally:
            release.set()
        assert analysis.result(timeout=5).status_code == 200
        assert revoke.result(timeout=5).status_code == 200
        assert client.post("/analyze", headers=headers, json={"text": "synthetic"}).status_code == 403


def test_unauthenticated_valid_body_cannot_change_consent(tmp_path):
    app = main.create_app(tmp_path / "auth.sqlite3")
    with TestClient(app) as client:
        assert client.put("/consent", json={"granted": True}).status_code == 401
        assert client.delete("/account").status_code == 401


def test_ambiguous_credentials_count_toward_rate_limit(tmp_path):
    app = main.create_app(tmp_path / "rate.sqlite3", rate=1)
    with TestClient(app) as client:
        headers = [("Authorization", "Bearer invalid"), ("Authorization", "Bearer invalid")]
        assert client.get("/consent", headers=headers).status_code == 400
        assert client.get("/consent", headers=headers).status_code == 429


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
def test_permission_failure_is_generic(secured):
    secured.app.state.store.path.chmod(0o644)
    response = secured.get("/consent")
    assert response.status_code == 503
    assert response.json() == {"detail": "Service unavailable"}
    assert response.headers["cache-control"] == "no-store"


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
def test_symlink_failure_is_generic(secured):
    path = secured.app.state.store.path
    target = path.with_name("moved.sqlite3")
    path.rename(target)
    path.symlink_to(target)
    response = secured.get("/consent")
    assert response.status_code == 503
    assert response.json() == {"detail": "Service unavailable"}
    assert response.headers["cache-control"] == "no-store"
