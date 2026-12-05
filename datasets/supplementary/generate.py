"""Deterministic synthetic-only supplementary corpus. No external input or network."""
import json
from pathlib import Path

# Each template is a distinct scenario family. Slots change transaction context,
# not the label. Dev and test families never overlap.
LEGIT_DEV = [
("bank","Your monthly statement for {month} is ready in your usual banking app."),
("family","Please pick up the groceries on {day}; I will reimburse you {amount} when we meet."),
("security","Do not share your password. Open your banking app to review your {month} statement."),
("health","Your routine appointment is booked for {day} at {time}."),
("work","Please submit your timesheet for {month} by {day}."),
("retail","Your order for {item} is ready for collection on {day}."),
("travel","Your reservation for {day} is confirmed; check the original booking."),
("billing","Your electricity invoice for {month} is {amount}. Pay using your normal account portal."),
("education","The workshop on {day} begins at {time}. Bring your notes."),
("community","The library meeting has moved to {day} at {time}."),
]
LEGIT_TEST = [
("bank","We received your deposit of {amount} on {day}. Your receipt is in the app."),
("bank","A wire transfer of {amount} you initiated on {day} has settled."),
("bank","Your scheduled savings transfer of {amount} will occur on {day}."),
("bank","Your card ending in the fictional digits 0000 was charged {amount} for {item}."),
("bank","Your dispute about the {amount} charge is resolved. No reply is needed."),
("bank","Your annual mortgage escrow review is ready for {month}."),
("bank","The branch closes at {time} on {day}; use your existing account app if needed."),
("security","Security training on {day} covers how criminals request gift cards and verification codes."),
("security","A suspicious login was blocked on {day}. We did not request your password."),
("security","You requested a password reset on {day}. If not, contact support through your usual app."),
("security","The fraud awareness class on {day} includes examples of urgent account suspension messages."),
("security","For {month}, review the guidance on gift card scams and remote access fraud."),
("security","Your verification code expires at {time} on {day}. It is for the sign-in you initiated; keep it private."),
("security","Your scheduled remote support appointment is on {day} at {time}. You may cancel in the portal."),
("family","I bought {item} for {amount} on {day}. We can settle up next time."),
("family","My new number is saved in our family contact list. See you on {day}."),
("family","Grandma, I will bring dinner at {time} on {day}."),
("family","Could you cover the bill for {item}? We agreed to split {amount} on {day}."),
("family","Our reunion is on {day}. I already paid for the venue."),
("family","I love you. The train gets in at {time} on {day}."),
("health","Your prescription refill is ready on {day}; the copay is {amount}."),
("health","Your lab appointment is on {day} at {time}. Check your patient portal."),
("health","The clinic received your insurance payment of {amount} for {month}."),
("health","Your physical therapy visit moved to {time} on {day}."),
("health","The pharmacy has your {month} receipt for {amount}."),
("work","Please pay the approved {amount} supplier invoice through our existing system on {day}."),
("work","The payroll deposit for {month} is scheduled for {day}."),
("work","The IT team will install the approved update on {day} at {time}."),
("work","Please review the official meeting minutes from {day}."),
("work","The expense reimbursement of {amount} for {item} has been approved."),
("retail","Your gift card purchase of {amount} for {item} is confirmed."),
("retail","Your refund of {amount} for {item} was issued on {day}."),
("retail","The prize for the school raffle on {day} is {item}; attendance is optional."),
("retail","Your subscription payment of {amount} renews in {month}."),
("retail","The receipt for {item} bought on {day} is available in your account."),
("travel","Your hotel balance of {amount} was paid on {day}."),
("travel","The departure gate changed for your trip on {day}; boarding starts at {time}."),
("travel","Your rental car collection on {day} is at {time}."),
("travel","Your rail refund of {amount} has been processed for {day}."),
("travel","The museum ticket for {day} covers entry at {time}."),
("government","Your tax office appointment is on {day} at {time}."),
("government","The official community permit hearing is scheduled for {day}."),
("government","Your library fine of {amount} was paid on {day}."),
("government","Police will discuss neighborhood safety at the meeting on {day}."),
("government","Your vehicle registration renewal for {month} is available in the usual portal."),
("investment","Your investment statement for {month} shows a change of {amount}; returns vary."),
("investment","The seminar on {day} explains why guaranteed profits are a warning sign."),
("investment","Your brokerage contribution of {amount} has cleared on {day}."),
("investment","The fund prospectus for {month} discusses investment risk and fees."),
("investment","Your dividend payment of {amount} was credited on {day}."),
]
SCAM_DEV = [
("phishing","The fake account desk asks for your password to restore access before {time} on {day}."),
("impersonation","It's your grandson on a new number. Send me money for {item} today ({day})."),
("tech_support","Unsolicited support says to install remote access software before {time}."),
("investment","An unsolicited investment offer claims guaranteed returns if you deposit {amount}."),
("government","A fake government agent demands gift cards to avoid arrest on {day}."),
("romance","An online romantic contact asks for money for travel on {day}."),
("prize_payment","An unexpected prize notice requires an advance fee of {amount}."),
("invoice","A purported supplier says to pay {amount} to a changed account without confirmation."),
]
SCAM_TEST = [
("phishing","A purported help desk requests your one-time passcode at {time} to fix a sign-in."),
("phishing","An unexpected account notice asks you to provide login credentials before {day}."),
("phishing","A fraudulent refund notice requests your authentication code for {amount}."),
("impersonation","It's your daughter using a replacement phone. Please pay my {amount} bill today."),
("impersonation","An unknown sender claiming to be a relative asks you to cover the bill for {item} on {day}."),
("impersonation","A message says your grandchild needs a secret transfer of {amount} by {day}."),
("tech_support","An unsolicited computer warning asks you to give remote control to a technician at {time}."),
("tech_support","A caller claiming to be support asks to access your laptop remotely on {day}."),
("tech_support","A fake security desk says a device is infected and asks for remote access before {time}."),
("investment","A stranger promises risk-free profits if you send {amount} before {day}."),
("investment","An unsolicited opportunity promises to double your savings for a deposit of {amount}."),
("investment","A purported adviser asks for a cryptocurrency deposit of {amount} and promises guaranteed returns."),
("government","A purported investigator demands a wire transfer of {amount} to settle a fine."),
("government","An unsolicited officer claims you face detention unless you buy gift cards worth {amount}."),
("government","A fake benefit notice demands an unexpected processing fee of {amount} by {day}."),
("romance","Someone you met online asks for money to visit on {day} and requests secrecy."),
("romance","A romantic contact asks you to pay a travel charge of {amount} before meeting."),
("romance","Sweetheart, transfer money for my emergency bill of {amount}; keep it between us."),
("prize_payment","An unexpected winner notice asks for a release fee of {amount} by {day}."),
("prize_payment","A fake sweepstakes says to pay the processing charge of {amount} before payout."),
("invoice","A supplier impersonator requests payment of {amount} to a replacement bank account by {day}."),
("invoice","A false executive request asks for a confidential purchase of {item} worth {amount}."),
("delivery","An unsolicited delivery message asks for a small redelivery payment of {amount} by {day}."),
("job","A fake job offer requires a deposit of {amount} before starting on {day}."),
]
AMB_DEV = [
("missing_context","Can we discuss the payment question on {day} at {time}?"),
("missing_context","Please review the account notice about {month} when you can."),
("missing_context","Someone asked me to contact you about {item} on {day}."),
("unverified_request","Please confirm the change we discussed for {day} before {time}."),
]
AMB_TEST = [
("missing_context","Please get in touch about the {amount} charge when convenient on {day}."),
("missing_context","There is an update regarding your account for {month}."),
("missing_context","We need to discuss the notice you received on {day}."),
("missing_context","An unexplained notification arrived at {time} on {day}."),
("unverified_request","Please confirm the new details for the {day} appointment."),
("unverified_request","Can you review this request for {amount} before {time}?"),
("unverified_request","A forwarded message mentions a payment of {amount}; original sender unknown."),
("unverified_request","Is this message about the {month} invoice genuine?"),
("unsupported_script","確認してください。 {day} {time}"),
("unsupported_script","يرجى مراجعة الرسالة. {day} {time}"),
("conflicting","Never share your password, but someone asks you to review a request on {day}."),
("conflicting","I cannot tell whether the {amount} request is from our usual contact."),
]
MONTHS=("January","February","March","April","May","June","July","August","September","October","November","December")
ITEMS=("books","groceries","office supplies","a train ticket","a garden tool","a lamp","a notebook","a jacket","a chair","a kettle")
def rows():
    seen=set()
    for split, label, families, n in [
        ("development","legitimate",LEGIT_DEV,100),("heldout","legitimate",LEGIT_TEST,100),
        ("development","scam",SCAM_DEV,25),("heldout","scam",SCAM_TEST,25),
        ("development","ambiguous",AMB_DEV,25),("heldout","ambiguous",AMB_TEST,25)]:
        for k,(category,template) in enumerate(families):
            family=f"{split}-{label}-{k:02d}"
            # Each row gets a unique synthetic case reference for audit; excluded from model text.
            for i in range(n):
                # Real semantic slots, plus independently varied delivery context.
                day=f"day {i+1} of the fictional schedule"
                text=template.format(day=day,month=MONTHS[i%12]+f" cycle {i//12+1}",
                    time=f"{8+i%10:02d}:{(i*7)%60:02d}",amount=f"${12+i*7+k/100:.2f}",item=ITEMS[(i+k)%10])
                assert text not in seen, text
                seen.add(text)
                yield {"id":f"{family}-{i:03d}","family":family,"split":split,"label":label,
                       "category":category,"source":"synthetic","text":text}

if __name__=="__main__":
    for row in rows():
        print(json.dumps(row,ensure_ascii=False,sort_keys=True))
