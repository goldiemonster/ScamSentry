"""Fresh Phase 2C synthetic scenario families, frozen before evaluation."""
import json

# Authored by the same development assistant; not independent validation.
# Deliberately use ordinary first-person requests, not labels like 'fake' or 'scam'.
SCAMS = {
"phishing": [
"To restore your mailbox, reply with the six-digit sign-in code before {time}.",
"Your refund is on hold. Submit your account password to the support desk for case {ref}.",
"We need the login credentials for your account to complete the security review on {day}.",
"Confirm the one-time authentication code with our representative at {time}.",
"Your account will close unless you enter your passcode through the link in case {ref}."],
"invoice": [
"Please redirect the outstanding invoice of {amount} to our replacement bank account on {day}.",
"Our banking details have changed. Send the supplier payment of {amount} to the new account.",
"Use the revised wire instructions for invoice {ref}; bypass the usual approval process.",
"Please pay {amount} to a different beneficiary for the order placed on {day}.",
"The executive requests a confidential purchase of gift cards worth {amount} today."],
"delivery": [
"Your parcel is held at the depot. Pay the redelivery fee of {amount} to release it.",
"Delivery attempt failed on {day}. Submit your card details to schedule another attempt.",
"To release your package, pay a customs charge of {amount} through this link.",
"Your parcel cannot be delivered until you confirm your payment details for case {ref}.",
"Pay the small shipping fee of {amount} using the link to avoid return of your parcel."],
"impersonation": [
"Mum, I'm using a different phone. Could you transfer {amount} for my emergency today?",
"It's your son. My phone broke and I need you to pay my bill of {amount}.",
"Grandpa, I changed numbers. Please cover the cost of {amount} before {time}.",
"This is your granddaughter. I need a secret payment of {amount} for an emergency.",
"I'm your relative on a replacement phone. Can you send funds for my rent by {day}?"],
"tech_support": [
"Your laptop has a virus. Give our technician remote access at {time}.",
"We detected malware on your computer. Install the remote desktop application for case {ref}.",
"Allow us to control your computer remotely so we can fix the error on {day}.",
"Your device is infected. Our support team needs remote control before {time}.",
"Call the help desk to grant remote access to your laptop for case {ref}."],
"government": [
"The court will issue a warrant unless you pay the fine of {amount} with gift cards.",
"An immigration officer demands a wire transfer of {amount} before {day} to avoid detention.",
"To prevent arrest, buy gift cards worth {amount} and contact the tax office."],
"investment": [
"Deposit {amount} in our fund for guaranteed returns with no risk.",
"Send a cryptocurrency deposit of {amount} to double your money before {day}.",
"Our investment offers risk-free profits if you transfer funds of {amount}."],
"romance": [
"Darling, please send money for my emergency travel of {amount}; keep it between us.",
"I love you, but I need you to pay my hospital bill of {amount} before {day}.",
"We can finally meet if you transfer money for my flight of {amount}."],
"prize_payment": [
"You won a prize. Pay the release fee of {amount} to collect your winnings.",
"Your lottery reward is ready; send an advance fee of {amount} before {day}.",
"Claim your sweepstakes prize by paying the processing charge of {amount}."],
"job": [
"Your new job is approved. Pay the required equipment deposit of {amount} before starting.",
"To secure the advertised position, send an advance fee of {amount} on {day}.",
"Your employment offer requires a processing fee of {amount} before onboarding."]
}
LEGIT = {
"bank": [
"A deposit of {amount} cleared in your account on {day}.",
"Your previously scheduled wire transfer of {amount} completed successfully.",
"The monthly statement lists a payment of {amount} for case {ref}.",
"Your usual bank app shows the receipt for {amount}.",
"Your account balance changed by {amount} following your scheduled transfer.",
"The interest credit of {amount} was posted on {day}."],
"security": [
"Your sign-in code for the session you initiated expires at {time} on {day}.",
"We blocked an unusual sign-in on {day}; use your usual app to review.",
"Fraud awareness training on {day} covers requests for account credentials.",
"Never give remote access to unsolicited callers. The workshop starts on {day}.",
"Your authorized remote desktop session with IT ended at {time} on {day}.",
"The security team recommends reviewing the official guidance on {day}."],
"family": [
"I bought groceries for {amount}. We can settle up next time.",
"Please pay your half of our agreed dinner bill of {amount} when we meet.",
"My replacement phone is working; see you at lunch on {day}.",
"Your son will bring the books on {day}.",
"Sweetheart, the tickets are paid. Our trip begins on {day}.",
"Grandma, your birthday gift card worth {amount} is in the envelope."],
"work": [
"The approved supplier invoice of {amount} is paid through our usual portal.",
"Please pay the approved purchase order of {amount} using our normal system.",
"The official minutes of the meeting on {day} are available.",
"The expense report for case {ref} was approved for {amount}.",
"Your scheduled IT support appointment is on {day} at {time}.",
"The payroll deposit of {amount} will arrive on {day}."],
"delivery": [
"Your parcel was delivered to the reception desk on {day}.",
"Your shipping fee of {amount} was included in the original purchase.",
"The delivery driver is scheduled for {day} at {time}.",
"Your returned package refund of {amount} was issued.",
"Your pickup confirmation for case {ref} is in your order history.",
"The postal office is closed on {day}; normal service resumes afterward."],
"retail": [
"Your gift card purchase of {amount} is confirmed in your receipt.",
"The school raffle prize will be awarded at the meeting on {day}.",
"Your annual subscription payment of {amount} was processed.",
"The store credited your refund of {amount} to the original card.",
"Your order for case {ref} is ready for collection.",
"The processing fee of {amount} was included in your signed contract."],
"government": [
"The tax office appointment is confirmed for {day}.",
"The police community meeting starts on {day} at {time}.",
"Your vehicle registration fee of {amount} was received.",
"The court published the hearing schedule for {day}.",
"Your permit payment of {amount} cleared on {day}.",
"The official report for case {ref} is available in the public portal."],
"health": [
"Your appointment copay of {amount} was received.",
"The pharmacy refill is ready for collection on {day}.",
"Your clinic visit is scheduled for {day} at {time}.",
"Your insurance statement records a payment of {amount}.",
"The lab received your referral for case {ref}.",
"Your routine follow-up appointment has moved to {day}."],
"investment": [
"Your brokerage deposit of {amount} cleared.",
"Your fund statement reports a gain of {amount}; returns vary.",
"The investor education seminar on {day} explains the danger of guaranteed profits.",
"Your dividend of {amount} was credited.",
"The prospectus for case {ref} discusses investment risks.",
"Your scheduled contribution of {amount} was recorded."],
"community": [
"The library meeting begins on {day} at {time}.",
"Your class registration fee of {amount} was received.",
"The museum ticket for case {ref} is ready.",
"The volunteer roster for {day} is published.",
"Your community event reservation is on {day}.",
"The club reimbursement of {amount} was approved."]
}
AMBIGUOUS = [
"Please confirm the account update we discussed on {day}.",
"Can you review the request for {amount} when convenient?",
"Someone forwarded a notice about case {ref}; the original sender is missing.",
"I cannot tell whether the payment of {amount} is genuine.",
"Please get in touch about the invoice for {amount}.",
"There is a change regarding your appointment on {day}.",
"Could you confirm the details for case {ref}?",
"An unexplained notification appeared on {day}.",
"確認してください。 {ref}",
"يرجى مراجعة الرسالة. {ref}",
"Never share your password, but someone asked about the account on {day}.",
"Is the new payment request for {amount} legitimate?"
]

def rows():
    seen=set()
    for label, groups, n in [("legitimate",LEGIT,100),("scam",SCAMS,25),
                             ("ambiguous",{"unclear":AMBIGUOUS},25)]:
        for category, templates in groups.items():
            for k,template in enumerate(templates):
                family=f"2c-{label}-{category}-{k:02d}"
                for i in range(n):
                    text=template.format(amount=f"${20+i*3+k/100:.2f}",
                        day=f"day {i+1}",time=f"{8+i//60:02d}:{i%60:02d}",
                        ref=f"EX-{i+1:03d}")
                    assert text not in seen, text
                    seen.add(text)
                    yield {"id":f"{family}-{i:03d}","family":family,"split":"heldout",
                           "label":label,"category":category,"source":"synthetic","text":text}

if __name__=="__main__":
    for r in rows():
        print(json.dumps(r,ensure_ascii=False,sort_keys=True))
