"""Intent-gated severity; correlated evidence cannot add to severity."""
import re
from .actionable import SPLIT, CONTACT_RE, FAMILY, CHANGE
from .schemas import Finding

ADVICE=re.compile(r"\b(?:ignore (?:any|such|the) (?:request|message)|be cautious|hang up|verify with .{0,65} before sending|no money needs to be sent)\b")
CONDITIONAL_NONPAYMENT=re.compile(r"\b(?:if|unless) you (?:don't|do not) pay\b")

BOUNDARY=re.compile(r"\b(?:and|then)\s+(?=(?:please\s+)?(?:send|give|submit|provide|pay|transfer|enter|install|grant|reply|share)\b)")
NEGATED=re.compile(r"\b(?:never|do not|don't|did not|didn't|will not|won't|will never|not required|no action is needed|no payment is required|should not)\b")
EDUCATION=re.compile(r"\b(?:training|seminar|workshop|awareness|class|guidance|warning sign|examples? of|report discusses|report .{0,40} discusses|explains why|covers how|covers requests)\b")
COMPLETED=re.compile(r"\b(?:was|were|has been|have been|already)\s+(?:paid|received|approved|confirmed|processed|credited|refunded|completed|settled|included)|\b(?:cleared|settled|completed successfully|ended|was issued|was blocked|received your|payment .{0,40} cleared|purchase .{0,40} confirmed)\b")
NORMAL=re.compile(r"\b(?:approved|agreed|scheduled|usual|normal|previously authorized|initiated|original purchase|original booking)\b")
SOLICIT=re.compile(r"\b(?:please\s+)?(?:send|submit|provide|enter|reply with|read|tell|share|give|disclose|confirm|pay|remit|redirect|transfer|buy|purchase|cover|install|grant|allow|let us|use the revised|requests?|asks?|needs?|demands?|requires?|required|must|deposit|wire|wants?)\b")
DIRECT_PAY=re.compile(r"\b(?:please\s+)?(?:pay|paying|remit|redirect|transfer|send|buy|purchase|cover|deposit|wire|asks? (?:you )?(?:for|to)|requests?|demands?|requires?|required|needs?|wants?|make (?:a )?(?:crypto(?:currency)? |wire )?payment)\b")
CREDENTIAL=re.compile(r"\b(?:password|passcode|login credentials|login details|card details|payment details|(?:one-time |six-digit |sign-in |login |authentication |verification )+code)\b")
REMOTE=re.compile(r"\b(?:remote (?:access|control|desktop)|remotely|control of your (?:computer|device))\b")
REMIT=re.compile(r"\b(?:pay|payment|invoice|supplier|transfer|remit|wire|beneficiary|banking details|bank details|account details|bank account|banking instructions|purchase|fee|charge|deposit|funds|money|bill|cost|amount|gift cards?|bitcoin|cryptocurrency|crypto payment)\b|\$\d")
DESTINATION=re.compile(r"\b(?:bank account|bank details|banking details|beneficiary|wire instructions|payment instructions|banking instructions|replacement account|new account|changed account|different account|alternate account)\b")
CHANGED=re.compile(r"\b"+CHANGE+r"\b")
DELIVERY=re.compile(r"\b(?:parcel|package|delivery|redelivery|shipping|shipment|customs)\b")
PRESSURE=re.compile(r"\b(?:release|held|waiting|failed|cannot|avoid return|prevent return|another attempt|redelivery|through this link|using the link|required|before payout)\b")
FAMILY_RE=re.compile(r"\b"+FAMILY+r"\b")
SECRET=re.compile(r"\b(?:secret|secrecy|confidential|keep it between us|don't tell|don't mention)\b")
BYPASS=re.compile(r"\b(?:bypass|skip|without)\b.{0,50}\b(?:approval|confirmation|checking|verification)\b")
THREAT=re.compile(r"\b(?:arrest|detention|warrant|fine|penalty|settle your case|account suspended|account is suspended)\b")
METHOD=re.compile(r"\b(?:gift cards?|wire transfer|bitcoin|cryptocurrency|crypto payment)\b")
INVEST=re.compile(r"\b(?:guaranteed (?:returns|profits?)|risk-free|no risk|doubles? your (?:money|savings))\b")
ROMANCE=re.compile(r"\b(?:darling|sweetheart|i love you|i miss you|romantic contact|met online|so we can (?:finally )?meet|finally meet|relationship)\b")
PRIZE=re.compile(r"\b(?:prize|lottery|sweepstakes|reward|winnings|winner notice)\b")
JOB=re.compile(r"\b(?:job|employment|position|onboarding|equipment)\b")
FEE=re.compile(r"\b(?:advance fee|release fee|processing (?:fee|charge)|deposit|payment|charge|fee)\b")


def clauses(text):
    return [p.strip() for c in SPLIT.split(text) for p in BOUNDARY.split(c) if p.strip()]


def descriptive(clause):
    clean=re.sub(r"\b(?:don't|do not)\s+(?:tell|mention|call)\b","",clause)
    if ADVICE.search(clause) or EDUCATION.search(clause) or COMPLETED.search(clause):
        return True
    # Nonpayment conditional is coercion, not a denial of solicitation.
    if THREAT.search(clause) and CONDITIONAL_NONPAYMENT.search(clean):
        clean=CONDITIONAL_NONPAYMENT.sub("if you pay",clean)
    return bool(NEGATED.search(clean))


def signals(text, directed=False):
    parts=clauses(text)
    usable=[c for c in parts if not descriptive(c)]
    joined=" ".join(usable)
    requests=[c for c in usable if SOLICIT.search(c)]
    pay=[c for c in usable if DIRECT_PAY.search(c) and REMIT.search(c)]
    unusual_pay=[c for c in pay if not NORMAL.search(c) or CHANGED.search(c) and DESTINATION.search(c)]
    result=[]
    def add(key,reason,category,points):
        result.append(Finding(key,reason,points,category,"high" if points>=60 else "medium"))
    def linked(pattern, clause):
        if not directed:
            return bool(pattern.search(clause))
        # Candidate B requires the requested object after a solicitation verb,
        # in the same clause and within a bounded span. No reverse co-occurrence.
        return any(pattern.search(clause,m.end(),min(len(clause),m.end()+100))
                   for m in SOLICIT.finditer(clause))
    if any(linked(CREDENTIAL,c) for c in requests):
        add("credential_solicitation","Request to disclose credentials or payment information","phishing",65)
    if any(linked(REMOTE,c) for c in requests):
        add("remote_solicitation","Request for remote computer access","tech_support",65)
    if unusual_pay and CHANGED.search(joined) and DESTINATION.search(joined):
        add("payment_redirect","Request involving changed payment destination","invoice",65)
    if unusual_pay and BYPASS.search(joined):
        add("approval_bypass_intent","Financial request bypassing verification","invoice",65)
    if unusual_pay and SECRET.search(joined) and re.search(r"\b(?:executive|supplier|purchase|invoice|beneficiary)\b",joined):
        add("confidential_purchase","Confidential financial purchase request","invoice",65)
    if unusual_pay and DELIVERY.search(joined) and (PRESSURE.search(joined) or FEE.search(joined)):
        add("delivery_solicitation","Delivery payment request with release or fee condition","delivery",40)
    if unusual_pay and FAMILY_RE.search(joined) and (CONTACT_RE.search(joined) or SECRET.search(joined)):
        add("family_solicitation","Family identity claim paired with unusual payment request","impersonation",65)
    if unusual_pay and THREAT.search(joined) and (METHOD.search(joined) or re.search(r"\b(?:arrest|detention|warrant)\b",joined)):
        add("coercive_payment","Coercive financial demand","government",65)
    if unusual_pay and INVEST.search(joined):
        add("investment_solicitation","Financial solicitation with unusually certain returns","investment",65)
    if unusual_pay and ROMANCE.search(joined):
        add("romance_solicitation","Personal relationship paired with financial request","romance",65)
    if unusual_pay and PRIZE.search(joined):
        add("prize_solicitation","Payment required for a reward","prize_payment",65)
    if unusual_pay and JOB.search(joined) and FEE.search(joined):
        add("employment_fee","Employment-related advance payment request","job",40)
    if unusual_pay and not result:
        add("financial_solicitation","Unverified financial request","other",35)
    return result, bool(parts and not usable), bool(unusual_pay)


def grouped_score(findings):
    groups={}
    for finding in findings:
        group="financial" if finding.category not in ("phishing","tech_support") else finding.category
        groups[group]=max(groups.get(group,0),finding.points)
    return max(groups.values(),default=0)
