from app.detection.engine import assess
from app.detection.preprocessing import normalize
from app.detection.baseline import assess as baseline


def test_context_and_explanations():
    assert assess("Never share your password or verification code with anyone.")["risk_level"] == "low"
    assert assess("Dad, this is my new number. Send me money today.")["risk_level"] == "high"
    assert assess("Install remote access software so we can fix your computer.")["risk_level"] == "high"
    result = assess("Never share your password. Send me your verification code now.")
    assert result["risk_level"] == "high"
    assert result["findings"][0]["id"] == "credential"
    assert "verification code now" not in str(result)


def test_uncertainty_and_normalization():
    assert assess("Hi")["assessment_status"] == "unable_to_assess"
    assert assess("確認してください。")["risk_level"] == "unable"
    assert normalize("ＵＲＧＥＮＴ\u200b  NOW") == "urgent now"
    assert assess("Send me money today.")["risk_level"] == "medium"
    assert baseline("Urgent gift card password")["risk_level"] == "high"


def test_structured_response_preserves_contract(secured):
    result = secured.post("/analyze", json={"text": "Send me money today."}).json()
    assert result["engine_version"] == "rules-v2"
    assert result["assessment_status"] == "assessed"
    assert result["potential_harm"] == "high"
    assert result["findings"][0]["reason"]
    assert "not a probability" in result["disclaimer"]
