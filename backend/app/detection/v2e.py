from dataclasses import asdict
from .preprocessing import normalize
from .v2b import assess as assess_v2b
from .severity_v2e import signals, grouped_score
from .policy import GUIDANCE


def candidate(text, directed):
    normalized=normalize(text)
    previous=assess_v2b(text)
    evidence, descriptive, financial=signals(normalized, directed=directed)
    score=grouped_score(evidence)
    if evidence:
        level="high" if score>=60 else "medium"
        reason=None
        harm="high" if any(f.harm=="high" for f in evidence) or financial else "medium"
    else:
        harm="unknown"
        level="unable" if previous["risk_level"] in ("medium","high","unable") else "low"
        if descriptive and previous["risk_level"]!="unable":
            level="low"
        reason=(previous.get("uncertainty_reason") or "no_actionable_solicitation") if level=="unable" else None
    return {"risk_score":score,"risk_level":level,"potential_harm":harm,
            "assessment_status":"unable_to_assess" if level=="unable" else "assessed",
            "findings":[asdict(f) for f in evidence],"recommendation":GUIDANCE[level],
            "disclaimer":previous["disclaimer"],"engine_version":"rules-v2e-directed" if directed else "rules-v2e-narrow",
            "uncertainty_reason":reason}


def narrow(text):
    return candidate(text, False)


def directed(text):
    return candidate(text, True)
