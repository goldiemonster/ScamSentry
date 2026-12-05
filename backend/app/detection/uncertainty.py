"""Conservative text-only uncertainty. Never downgrade strong actionable evidence."""
import re
from .context import PREVENTIVE
from .preprocessing import insufficient

# Generic requests are not evidence of identity or fraud.
VAGUE = re.compile(r"\b(?:please|can you|can we|could you|we need to|there is an update|someone asked|someone asks|forwarded message|original sender unknown|cannot tell|not sure|unexplained|is this message)\b")
CONTEXT = re.compile(r"\b(?:account|notice|request|payment|charge|invoice|details|change|notification|message|matter|question)\b")
CONFLICT = re.compile(r"\b(?:but|however|although)\b")
WEAK = {"identity","authority","romance","reward","urgency","link"}


def uncertainty_reason(text, result):
    if result["risk_level"] == "high":
        return None
    ids = {f["id"] for f in result["findings"]}
    if insufficient(text) and not ids:
        return "insufficient_text"
    if result["risk_level"] == "unable":
        return "insufficient_context"
    if PREVENTIVE.search(text) and CONFLICT.search(text) and ids <= WEAK:
        return "conflicting_context"
    if ids <= WEAK and VAGUE.search(text) and CONTEXT.search(text):
        return "unverified_request"
    if ids and ids <= WEAK and result["risk_level"] == "medium":
        return "weak_context_only"
    return None
