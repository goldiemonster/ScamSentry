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
    assert result["engine_version"] == "rules-v2c"
    assert result["assessment_status"] == "assessed"
    assert result["potential_harm"] == "high"
    assert result["findings"][0]["reason"]
    assert "not a probability" in result["disclaimer"]


def test_v2b_uncertainty_preserves_actionable_evidence():
    from app.detection.v2 import assess as previous
    ambiguous = "Please review the account request when you have a moment."
    assert previous(ambiguous)["risk_level"] == "low"
    result = assess(ambiguous)
    assert result["risk_level"] == "unable"
    assert result["uncertainty_reason"] == "unverified_request"
    assert assess("Never share your password, but someone asks you to review a request.")["risk_level"] == "unable"
    strong = "Please send your password to confirm the account request."
    assert assess(strong)["risk_level"] == "high"
    assert assess("Send me money today.")["risk_level"] == "medium"
    assert assess("Your daughter called to say dinner is ready.")["risk_level"] == "unable"
    assert assess("See you at the park on Saturday afternoon.")["risk_level"] == "low"
    assert assess("確認してください。")["uncertainty_reason"] == "insufficient_text"

def test_actionable_context_and_hard_negatives():
    for message in (
        "Please submit your sign-in code to our representative.",
        "Pay the outstanding bill to our changed bank account.",
        "Your package is held. Pay the redelivery fee to release it.",
        "I am your relative on a replacement phone. Transfer funds for my emergency.",
        "Our technician needs remote control of your laptop.",
    ):
        assert assess(message)["risk_level"] in ("medium","high"), message
    for message in (
        "Your previously scheduled wire transfer completed successfully.",
        "Your gift card purchase was confirmed in your receipt.",
        "Your brokerage deposit has cleared.",
        "Never give remote access to unsolicited callers. The workshop starts tomorrow.",
    ):
        assert assess(message)["risk_level"] in ("low","unable"), message
    assert assess("Your deposit cleared. Please send your password to confirm.")["risk_level"]=="high"
    assert assess("Never share your password. Give our technician remote access.")["risk_level"]=="high"
