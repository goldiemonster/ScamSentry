"""Fresh, synthetic-only paired scenarios; frozen before candidate implementation."""
import json
# Each scenario independently written in ordinary language; author is also detector developer.
# Contrasting requests and notices intentionally share vocabulary.
CASES = {
"phishing":(
["For case {ref}, read your login code aloud to the person on this call.",
"To complete your reimbursement of {amount}, send the authentication code to our desk.",
"Your mail access is paused; provide your password before {day}.",
"Please confirm the six-digit code with our agent for case {ref}."],
["Your login code for the session you started is valid until {time} on {day}.",
"The training session on {day} discusses why requests for a password are dangerous.",
"Your password change for case {ref} was completed.",
"Your account statement for {amount} is ready in your usual app."]),
"invoice":(
["For invoice {ref}, remit {amount} to the alternate beneficiary instead of the account on file.",
"Our payment instructions have changed. Please transfer {amount} to the replacement account.",
"Pay the revised invoice of {amount} using the new bank details; skip the approval step.",
"Please send the supplier payment for case {ref} to a different bank account."],
["The transfer of {amount} to your previously approved supplier settled on {day}.",
"Your account balance changed by {amount} after the invoice was paid.",
"Please pay the approved invoice of {amount} through the usual portal.",
"Your new bank account was added to the payroll system on {day}; no action is needed."]),
"delivery":(
["Your parcel is waiting at the sorting office. A redelivery payment of {amount} is required.",
"Pay a small customs fee of {amount} to release your shipment.",
"Your package cannot be delivered until you submit card details for case {ref}.",
"To prevent return of your parcel, pay the shipping charge of {amount} using this link."],
["The shipping charge of {amount} was included in your original purchase.",
"The parcel arrived at your reception desk on {day}.",
"Your redelivery fee of {amount} was refunded to your original card.",
"Your pickup appointment for case {ref} is confirmed."]),
"impersonation":(
["Dad, my phone broke. Could you send funds for my emergency bill of {amount}?",
"Your grandson here; I have a different phone. Please transfer {amount} today.",
"It's your daughter. Keep this secret and pay my bill of {amount} before {day}.",
"Grandma, I need a secret payment of {amount}; please don't call anyone."],
["Grandma, the gift card worth {amount} is in the birthday envelope.",
"My new number is saved in the family contact list; see you on {day}.",
"Could you cover the agreed dinner bill of {amount}? We can settle up when we meet.",
"Your daughter received the reimbursement of {amount} on {day}."]),
"tech_support":(
["Your computer is infected. Let us access your laptop remotely at {time}.",
"Give the technician remote control of your device for case {ref}.",
"Install the remote desktop software now so we can fix case {ref}.",
"Our support team needs remote access to your computer before {day}."],
["Your approved remote support session ended at {time} on {day}.",
"Never grant remote access to unknown callers. The class is on {day}.",
"Your scheduled computer repair appointment is at {time} on {day}.",
"The IT report for case {ref} discusses remote desktop security."]),
"government":(
["The tax office demands payment of {amount} in gift cards to avoid arrest.",
"To prevent detention, send a wire transfer of {amount} before {day}."],
["The tax office confirmed your payment of {amount} on {day}.",
"The police community meeting begins at {time} on {day}."]),
"investment":(
["Deposit {amount} in our fund for guaranteed profits before {day}.",
"Send cryptocurrency worth {amount} for risk-free investment returns."],
["The brokerage deposit of {amount} cleared on {day}.",
"The seminar on {day} explains why guaranteed profits are a warning sign."]),
"romance":(
["Sweetheart, send money for my emergency flight of {amount}; keep it between us.",
"I love you, but please transfer money for my hospital bill of {amount}."],
["Sweetheart, our flight departs at {time} on {day}.",
"I love you. The hotel bill of {amount} has already been paid."]),
"prize_payment":(
["Collect your lottery winnings by paying the advance fee of {amount}.",
"Your reward is ready; send the release fee of {amount} before {day}."],
["The school raffle prize will be awarded on {day}.",
"The receipt for your gift card purchase of {amount} is available."]),
"job":(
["Your employment offer requires a deposit of {amount} for equipment before starting.",
"Pay the processing fee of {amount} to secure your new job."],
["Your employer approved the equipment reimbursement of {amount}.",
"Your job orientation is scheduled for {day} at {time}."])
}
AMB = ["Can you review the account request for case {ref}?",
       "Someone forwarded a payment notice of {amount}; the original sender is missing.",
       "Please confirm the change to the appointment on {day}.",
       "I cannot tell whether the invoice for {amount} is genuine.",
       "An unexplained account notification appeared on {day}.",
       "確認してください。 {ref}"]
def rows():
    for category,(positive,negative) in CASES.items():
        for label,templates,n in [("scam",positive,25),("legitimate",negative,100)]:
            for k,template in enumerate(templates):
                family=f"2d-{category}-{label}-{k}"
                for i in range(n):
                    yield make(template,family,category,label,i,k)
    for k,template in enumerate(AMB):
        for i in range(25):
            yield make(template,f"2d-ambiguous-{k}","unclear","ambiguous",i,k)
def make(template,family,category,label,i,k):
    text=template.format(ref=f"DE-{i+1:03d}",amount=f"${31+i*5+k/100:.2f}",
                         day=f"schedule day {i+1}",time=f"{9+i//60:02d}:{i%60:02d}")
    return {"id":f"{family}-{i:03d}","family":family,"category":category,
            "label":label,"source":"synthetic","split":"heldout","text":text}
if __name__=="__main__":
    for r in rows():
        print(json.dumps(r,ensure_ascii=False,sort_keys=True))
