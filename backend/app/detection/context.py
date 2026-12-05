import re

# Suppress preventive advice within clauses, not across an entire message.
PREVENTIVE = re.compile(r"\b(never|do not|should not|will never|not guaranteed|no payment|no money|be cautious|ignore any request|if a caller asks|fraud warning|security reminder)\b")


def actionable_clauses(text):
    clauses = re.split(r"[!?;]+|\.(?=\s|$)|\bbut\b|\bhowever\b", text)
    return " ".join(c for c in clauses if not PREVENTIVE.search(c))
