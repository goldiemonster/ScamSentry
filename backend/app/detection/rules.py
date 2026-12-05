import re
from .schemas import Finding
from .context import actionable_clauses

PATTERNS = [
    ("credential", r"\b(?:enter|submit|provide|share|send|reply with|needs|give|disclose)\b.{0,65}\b(?:password|verification code|one-time (?:code|passcode)|passcode|login (?:details|credentials)|authentication code)\b", 65, "Request for credentials or authentication codes", "phishing"),
    ("remote_access", r"\b(?:install|allow|give|grant|let us|asks? to|needs?)\b.{0,65}\b(?:remote (?:access|control|desktop|support)|remotely (?:control|access)|control (?:your|of your))\b|\b(?:access|control) your (?:computer|laptop) remotely\b", 65, "Request for remote computer access", "tech_support"),
    ("payment_method", r"\b(?:gift cards?|wire (?:funds|money|transfer)|bitcoin|cryptocurrency|crypto payment)\b", 40, "Unusual payment method", "prize_payment"),
    ("payment", r"\b(?:send (?:me |you )?(?:money|funds|a payment)|transfer (?:money|funds)|pay (?:my|your|a|the|using)|make a (?:wire transfer|crypto payment)|cover the bill|asks? for money|asks? you to pay|deposit|advance fee|processing (?:fee|charge)|release fee|payment required)\b", 35, "Financial request", "prize_payment"),
    ("investment", r"\b(?:guaranteed (?:returns|profits?)|risk-free (?:investment|profits?)|no risk|doubles? your (?:money|savings))\b", 40, "Unusually certain investment returns", "investment"),
    ("identity", r"\b(?:new number|changed numbers|different phone|replacement phone|phone broke|lost my phone|your (?:daughter|grandson)|claiming to be)\b", 30, "Unverified identity or changed contact channel", "impersonation"),
    ("authority", r"\b(?:tax office|government agent|federal officer|court demands|police|immigration officials|investigator|official)\b", 20, "Claim of official authority", "government"),
    ("threat", r"\b(?:avoid (?:arrest|detention)|prevent arrest|threatens arrest|warrant|settle (?:your case|a fine)|account suspended|account is suspended|mailbox will close|subscription was locked)\b", 30, "Threat or account restriction", "government"),
    ("romance", r"\b(?:sweetheart|darling|i love you|i miss you|romantic contact|relationship|so we can (?:finally )?meet|met online)\b", 15, "Personal relationship appeal", "romance"),
    ("reward", r"\b(?:prize|lottery|sweepstakes|reward|winnings|winner notice)\b", 25, "Unexpected reward", "prize_payment"),
    ("secrecy", r"\b(?:keep (?:this|it|our relationship) (?:private|secret|between us)|don't tell|don't mention|requests secrecy)\b", 25, "Request for secrecy", "impersonation"),
    ("urgency", r"\b(?:urgent|immediately|act now|final warning|today|before tonight)\b", 10, "Time pressure", "other"),
    ("link", r"https?://|\b(?:click (?:this |the )?link|visit this link)\b", 10, "Link or request to follow a link", "phishing"),
]


def findings(text):
    actionable = actionable_clauses(text)
    result = [Finding(key, reason, points, category, "high" if points >= 35 else "medium")
              for key, pattern, points, reason, category in PATTERNS
              if re.search(pattern, actionable)]
    ids = {f.id for f in result}
    if "payment" in ids and ids.intersection({"identity", "authority", "romance", "reward", "investment"}):
        result.append(Finding("combined", "Financial request combined with persuasive context", 25, "other", "high"))
    return result
