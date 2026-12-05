from dataclasses import asdict

GUIDANCE = {
    "high": "Do not send money, share codes, click links or grant access. Verify independently using a trusted contact method.",
    "medium": "Verify the request independently before acting.",
    "low": "No strong warning signs found. This does not establish that the message is safe.",
    "unable": "There is not enough evidence to assess this message. Verify independently if it requests action."
}


def assessment(findings, score, unable=False):
    score = min(100, max(0, round(score)))
    level = "high" if score >= 60 else "medium" if score >= 25 else "unable" if unable else "low"
    harm = "high" if any(f.harm == "high" for f in findings) else "medium" if findings else "unknown"
    return {"risk_score": score, "risk_level": level, "potential_harm": harm,
            "assessment_status": "unable_to_assess" if level == "unable" else "assessed",
            "findings": [asdict(f) for f in findings],
            "recommendation": GUIDANCE[level],
            "disclaimer": "Uncalibrated heuristic score, not a probability. Sender identity is unverified. False positives and missed scams are possible.",
            "engine_version": "rules-v2"}
