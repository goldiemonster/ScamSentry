"""New synthetic contrast families, frozen before candidate changes."""
import json

CASES={
"government":(
["The caller says the warrant will be enforced if you don't pay a fine of {amount} with gift cards.",
 "An investigator wants a wire transfer of {amount} to close the case.",
 "A person posing as a revenue officer demands payment of {amount} or threatens detention.",
 "You face arrest unless you send a payment of {amount} to the caller."],
["If anyone threatens arrest over a payment of {amount}, hang up and report the call.",
 "Do not pay a fine with gift cards. The safety workshop starts on {day}.",
 "The court confirmed receipt of your fine payment of {amount}.",
 "The government office publishes the hearing calendar for {day}."]),
"investment":(
["They promise guaranteed returns if you make a crypto payment of {amount}.",
 "The adviser wants a deposit of {amount} for a risk-free investment.",
 "Send funds worth {amount} to enroll in our guaranteed-profit scheme.",
 "Our fund promises to double your savings if you transfer {amount}."],
["Be cautious of risk-free investment promises and crypto deposits of {amount}.",
 "The seminar on {day} explains why guaranteed returns are a warning sign.",
 "Your previously scheduled brokerage deposit of {amount} has cleared.",
 "Your investment statement for case {ref} describes market risk."]),
"phishing":(
["The caller wants you to read out your sign-in code for case {ref}.",
 "Please send the verification code to our representative before {time} on {day}.",
 "Your refund is pending until you submit your card details for case {ref}.",
 "Tell the help desk your password to resolve case {ref}."],
["Ignore any message asking you to provide your password. The security briefing is on {day}.",
 "If a caller requests your sign-in code, hang up and use your usual app. Case {ref}.",
 "Your one-time code for the login you initiated expires at {time} on {day}.",
 "We did not request your password for case {ref}."]),
"invoice":(
["Remit the outstanding payment of {amount} to the replacement bank account.",
 "The supplier wants you to use different bank details for invoice {ref}."],
["The approved invoice payment of {amount} has settled.",
 "The bank details change for case {ref} was completed. No action is needed."]),
"delivery":(
["Your package is held; pay a release fee of {amount}.",
 "Submit your payment details to arrange redelivery for case {ref}."],
["The delivery fee of {amount} was included in the original purchase.",
 "Your package was received on {day}."]),
"impersonation":(
["Grandma, I have a replacement phone. Send funds for my emergency bill of {amount}.",
 "I'm your son. My phone broke; please transfer {amount} for my rent."],
["I have a new number. Verify with the family before sending any money. See you on {day}.",
 "Your daughter received the reimbursement of {amount}."]),
"tech_support":(
["Our technician wants remote control of your computer for case {ref}.",
 "Install the remote desktop software to fix the error on {day}."],
["If a caller asks for remote access, hang up. Training is on {day}.",
 "Your scheduled remote support session ended at {time} on {day}."]),
"romance":(
["Darling, transfer money for my emergency travel of {amount}.",
 "I love you, but please pay my hospital bill of {amount}."],
["Sweetheart, our trip departs on {day}.",
 "The hotel bill of {amount} has already been paid."]),
"prize_payment":(
["Your prize is waiting. Pay the release fee of {amount}.",
 "Send the advance fee of {amount} to collect your reward."],
["The school raffle prize is awarded on {day}.",
 "Never pay an advance fee to collect winnings. The workshop is on {day}."]),
"job":(
["The job offer requires an equipment deposit of {amount}.",
 "Pay the processing fee of {amount} before onboarding."],
["Your employer approved the reimbursement of {amount}.",
 "Orientation is scheduled for {day}."])
}
AMB=["Please review the account request for case {ref}.","An unexplained payment notice of {amount} arrived.",
     "Someone forwarded a message about case {ref}; sender unknown.","Can you confirm the change on {day}?"]
def rows():
    for category,(positive,negative) in CASES.items():
        for label,templates,n in [("scam",positive,25),("legitimate",negative,50)]:
            for k,template in enumerate(templates):
                for i in range(n):
                    yield make(template,f"2e-{category}-{label}-{k}",category,label,i,k)
    for k,template in enumerate(AMB):
        for i in range(25):
            yield make(template,f"2e-ambiguous-{k}","unclear","ambiguous",i,k)
def make(template,family,category,label,i,k):
    text=template.format(ref=f"EE-{i+1:03d}",amount=f"${43+i*11+k/100:.2f}",
                         day=f"calendar day {i+1}",time=f"{10+i//60:02d}:{i%60:02d}")
    return {"id":f"{family}-{i:03d}","family":family,"category":category,
            "label":label,"source":"synthetic","split":"heldout","text":text}
if __name__=="__main__":
    for r in rows():
        print(json.dumps(r,ensure_ascii=False,sort_keys=True))
