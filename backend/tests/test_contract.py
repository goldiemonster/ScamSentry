"""Synthetic-only contract tests; no external services or credentials."""
import pytest
from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)


@pytest.mark.parametrize("payload", [{}, {"text": None}, {"text": "x" * 10001}])
def test_invalid_input_rejected(payload):
    assert client.post("/analyze", json=payload).status_code == 422


def test_maximum_message_length():
    response = client.post("/analyze", json={"text": "x" * 10000})
    assert response.status_code == 200
    assert response.json()["risk_score"] == 0


@pytest.mark.parametrize(
    ("message", "score", "level"),
    [
        ("urgent", 15, "low"),
        ("gift card", 25, "medium"),
        ("urgent gift card account suspended", 60, "high"),
        ("URGENT URGENT", 15, "low"),
        ("urgent gift card password account suspended click this link prize https://example.invalid", 100, "high"),
    ],
)
def test_current_scoring_contract(message, score, level):
    response = client.post("/analyze", json={"text": message})
    assert response.status_code == 200
    result = response.json()
    assert result["risk_score"] == score
    assert result["risk_level"] == level
    assert isinstance(result["findings"], list)
    assert result["recommendation"]
    assert "not a probability" in result["disclaimer"]
