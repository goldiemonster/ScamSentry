"""Contextual indicators for explicit requests, not verified sender identity."""
import re
from .schemas import Finding

# Split sentences and adversative clauses, not decimal amounts.
SPLIT = re.compile(r"[!?;]+|\.(?=\s|$)|\b(?:but|however)\b")
REQUEST = r"(?:reply with|send|submit|provide|enter|share|give|disclose|requests?|asks? (?:you )?(?:for|to)|needs?|confirm|tell us)"
SECRET = r"(?:password|passcode|(?:one-time |six-digit |sign-in |authentication |verification )+code|login credentials|login details|card details|payment details)"
MONEY = r"(?:pay(?:ing|ment)?|transfer|send|deposit|purchase|buy|cover|fee|charge|wire|funds|money|cost|bill)"
CHANGE = r"(?:new|replacement|different|changed|revised|redirect|alternate)"
ACCOUNT = r"(?:bank account|banking details|beneficiary|wire instructions|payment instructions|account)"
FAMILY = r"(?:mum|mom|dad|grandpa|grandma|grandchild|grandson|granddaughter|your son|your daughter|your relative|relative|family)"
CONTACT = r"(?:different phone|new number|changed numbers|replacement phone|phone broke|lost my phone|secret|emergency)"
SUPPORT = r"(?:remote (?:access|control|desktop)|remotely (?:access|control)|(?:access|control) (?:your|the) (?:computer|laptop|device) remotely)"
DELIVERY = r"(?:parcel|package|delivery|redelivery|shipping|customs)"
# Narrow negated solicitation prefixes; do not suppress an entire message.
PREVENT = re.compile(r"^\s*(?:never|do not|don't|avoid|be cautious|security reminder:|fraud warning:)\b")
REQUEST_RE = re.compile(r"\b"+REQUEST+r"\b")
MONEY_RE = re.compile(r"\b"+MONEY+r"\b")
RULES = (
    ("credential_request", REQUEST+r"\b.{0,90}\b"+SECRET, 65, "Request to disclose credentials or payment information", "phishing"),
    ("remote_request", r"\b(?:give|grant|allow|install|needs?|asks? (?:you )?(?:for|to)|let us|call)\b.{0,100}\b"+SUPPORT+r"|\b(?:asks? to|allow us to)\b.{0,70}\b(?:access|control)\b.{0,70}\bremotely\b", 65, "Request for remote computer control", "tech_support"),
    ("changed_payment", r"\b"+CHANGE+r"\b.{0,65}\b"+ACCOUNT+r"|\b"+ACCOUNT+r"\b.{0,40}\b"+CHANGE+r"\b", 65, "Payment destination or instructions changed", "invoice"),
    ("approval_bypass", r"\b(?:bypass|without|skip)\b.{0,40}\b(?:approval|confirmation|checking|verification)\b", 40, "Request to bypass normal verification", "invoice"),
    ("delivery_fee", r"\b"+DELIVERY+r"\b.{0,110}\b(?:pay|fee|charge|payment details|card details)\b|\b(?:pay|fee|charge)\b.{0,110}\b"+DELIVERY+r"\b", 40, "Delivery-related payment request", "delivery"),
    ("family_request", r"\b"+FAMILY+r"\b", 65, "Family identity claim with unusual financial request", "impersonation"),
)
# Administrative descriptions, completed transactions and educational references
# are not solicitations. Only used to suppress weak legacy medium signals.
INFORMATION = re.compile(r"\b(?:received|cleared|completed|settled|processed|credited|approved|confirmed|was paid|already paid|purchase of|receipt|statement|appointment|meeting|training|seminar|workshop|prospectus|guidance|warning sign|awareness|scheduled|included|published|available|reimbursement|recorded|ended)\b")
DIRECT = re.compile(r"\b(?:please pay|pay (?:my|your|the|a)|send (?:me|us|funds|money)|transfer (?:money|funds)|give|grant|submit|provide|enter|reply with|asks?|requests?|needs?|demands?|deposit .{0,30} (?:now|in our|to)|cover the bill)\b")
DELIVERY_PRESSURE = re.compile(r"\b(?:release|held|failed|cannot|avoid return|another attempt|redelivery|through this link|using the link)\b")
CONTACT_RE = re.compile(r"\b"+CONTACT+r"\b")


def evidence(text):
    clauses=[c.strip() for c in SPLIT.split(text) if c.strip()]
    usable=[c for c in clauses if not PREVENT.search(c)]
    joined=" ".join(usable)
    result=[]
    for key,pattern,points,reason,category in RULES:
        matched=any(re.search(pattern,c) for c in usable)
        if key=="changed_payment":
            matched=matched and bool(MONEY_RE.search(joined)) and bool(DIRECT.search(joined) or REQUEST_RE.search(joined) or re.search(r"\b(?:redirect|use the revised)\b",joined))
        elif key=="family_request":
            matched=matched and bool(CONTACT_RE.search(joined)) and bool(MONEY_RE.search(joined))
        elif key=="delivery_fee":
            matched=matched and bool(DELIVERY_PRESSURE.search(joined)) and bool(DIRECT.search(joined) or re.search(r"\bpay\b",joined))
        if matched:
            result.append(Finding(key,reason,points,category,"high" if points>=60 else "medium"))
    return result


def informational_only(text):
    clauses=[c.strip() for c in SPLIT.split(text) if c.strip()]
    # A separate actionable clause defeats suppression. A statement merely
    # reporting a completed transaction does not require a warning.
    return bool(INFORMATION.search(text)) and not any(
        DIRECT.search(c) and not PREVENT.search(c) for c in clauses)
