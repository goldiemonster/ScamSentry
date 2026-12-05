import pytest
from fastapi.testclient import TestClient
from app.main import create_app


@pytest.fixture
def secured(tmp_path):
    app = create_app(tmp_path / "test.sqlite3", rate=1000)
    token = app.state.store.provision()
    with TestClient(app) as client:
        client.headers["Authorization"] = "Bearer " + token
        assert client.put("/consent", json={"granted": True}).status_code == 200
        yield client
