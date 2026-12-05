from .preprocessing import normalize
from .v2 import assess as assess_v2
from .uncertainty import uncertainty_reason
from .policy import GUIDANCE


def assess(text):
    result = assess_v2(text)
    reason = uncertainty_reason(normalize(text), result)
    result["engine_version"] = "rules-v2b"
    result["uncertainty_reason"] = reason
    if reason:
        result["risk_level"] = "unable"
        result["assessment_status"] = "unable_to_assess"
        result["recommendation"] = GUIDANCE["unable"]
    return result
