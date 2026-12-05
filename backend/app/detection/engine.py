from dataclasses import asdict
from .preprocessing import normalize
from .v2b import assess as assess_v2b
from .actionable import evidence, informational_only
from .policy import GUIDANCE


def assess(text):
    normalized=normalize(text)
    result=assess_v2b(text)
    extra=evidence(normalized)
    ids={f["id"] for f in result["findings"]}
    # Avoid double-counting equivalent old/new signals.
    equivalents={"credential_request":"credential","remote_request":"remote_access"}
    extra=[f for f in extra if equivalents.get(f.id) not in ids]
    result["engine_version"]="rules-v2c"
    if extra:
        result["findings"].extend(asdict(f) for f in extra)
        result["risk_score"]=min(100,result["risk_score"]+sum(f.points for f in extra))
        level="high" if result["risk_score"]>=60 else "medium" if result["risk_score"]>=25 else result["risk_level"]
        result.update(risk_level=level,assessment_status="assessed",uncertainty_reason=None,
                      recommendation=GUIDANCE[level])
        if any(f.harm=="high" for f in extra):
            result["potential_harm"]="high"
    elif result["risk_level"]=="medium" and informational_only(normalized):
        result.update(risk_level="unable",assessment_status="unable_to_assess",
                      uncertainty_reason="informational_context",recommendation=GUIDANCE["unable"])
    return result
