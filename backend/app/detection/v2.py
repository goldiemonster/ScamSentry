from .preprocessing import normalize, insufficient
from .rules import findings
from .policy import assessment


def assess(text):
    text = normalize(text)
    evidence = findings(text)
    return assessment(evidence, sum(f.points for f in evidence), insufficient(text) or (not evidence and len(text.split()) < 8))
