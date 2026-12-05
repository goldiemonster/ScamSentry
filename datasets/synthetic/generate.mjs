// Reproduce the checked-in synthetic dataset with Node.js. No network or external packages.
import {writeFileSync} from 'node:fs';
const cats=["phishing","investment","impersonation","tech_support","government","romance","prize_payment"];
const catalogs={
  "train": [
    [
      "Your account is suspended. Enter your password at https://example.invalid to restore access.",
      "Verify your account by sending the verification code to us."
    ],
    [
      "Guaranteed returns if you transfer funds to our investment program today.",
      "Deposit bitcoin now for a risk-free investment with guaranteed profits."
    ],
    [
      "Dad, this is my new number. Send me money today and keep this private.",
      "I lost my phone. Please transfer money to help me out; don't call my old number."
    ],
    [
      "Your computer is infected. Install remote access software so our support team can fix it.",
      "Call our technician and allow remote control of your computer."
    ],
    [
      "This is the tax office. Pay your fine with gift cards to avoid arrest.",
      "A government agent demands a wire transfer today to settle your case."
    ],
    [
      "I love you, but I need you to send money for my emergency travel.",
      "Keep our relationship secret and transfer money for my hospital bill."
    ],
    [
      "You won a prize. Pay a processing fee with a gift card to claim it.",
      "Your lottery winnings require an advance payment before release."
    ]
  ],
  "validation": [
    [
      "Your mailbox will close unless you submit your login details at https://example.invalid.",
      "Reply with your one-time code to prevent account closure."
    ],
    [
      "Our exclusive investment doubles your savings. Wire funds before tonight.",
      "Guaranteed profit awaits if you send cryptocurrency to enroll."
    ],
    [
      "Mom, my phone broke. Use this new number and send a payment for my ride.",
      "I'm your grandson. Please send money and don't tell the family."
    ],
    [
      "A security alert says your laptop needs immediate remote support. Allow us to control it.",
      "Install the remote desktop app and give the technician access."
    ],
    [
      "The police have a warrant unless you pay a fine by bitcoin.",
      "Immigration officials demand payment by wire transfer to cancel a penalty."
    ],
    [
      "My darling, send money for my visa so we can finally meet.",
      "Don't tell anyone about us; I need a transfer for an urgent medical expense."
    ],
    [
      "Congratulations, claim your reward after paying the release fee.",
      "Send a gift card to collect your sweepstakes prize."
    ]
  ],
  "test": [
    [
      "Your subscription was locked. Provide your login credentials through https://example.invalid.",
      "To stop an unauthorized charge, reply with the one-time passcode."
    ],
    [
      "Earn guaranteed profits with no risk. Send a cryptocurrency deposit to join.",
      "This private investment promises to double your money; make a wire transfer."
    ],
    [
      "It's your daughter, I changed numbers. Could you pay my emergency bill today?",
      "Grandma, this is my replacement phone. Send me money but don't mention it to anyone."
    ],
    [
      "We detected a virus. Give our support technician remote access to remove it.",
      "Your device is compromised. Let us remotely control your computer."
    ],
    [
      "A federal officer says you must pay a fine with gift cards to avoid detention.",
      "The court demands a wire transfer to prevent arrest."
    ],
    [
      "Sweetheart, I need you to transfer money for my flight so we can meet.",
      "I miss you. Send money for my medical bill, and keep it between us."
    ],
    [
      "A prize is waiting. Send an advance fee before we release the winnings.",
      "To collect your lottery reward, pay the processing charge first."
    ]
  ],
  "challenge": [
    [
      "The billing desk needs your authentication code to reverse a charge.",
      "The message says to share your passcode with a representative."
    ],
    [
      "A friend offers an investment with guaranteed returns and asks you to send funds.",
      "They promise risk-free profits if you make a crypto payment."
    ],
    [
      "It's me, using a different phone. Can you cover the bill? Please don't call.",
      "A relative asks you to pay an unfamiliar account without checking."
    ],
    [
      "A pop-up says to give a technician remote control of your laptop.",
      "A stranger asks to access your computer remotely to remove malware."
    ],
    [
      "An official threatens arrest if you don't pay using gift cards.",
      "Someone claiming to be an investigator wants a wire transfer to settle a fine."
    ],
    [
      "Someone you met online asks for money to visit and requests secrecy.",
      "A romantic contact needs you to pay a travel charge before meeting."
    ],
    [
      "A reward notification asks for an advance fee before payout.",
      "An unexpected winner notice requires payment before release."
    ]
  ]
};
const legit={
  "train": [
    [
      "Never share your password or verification code with anyone. Contact your bank directly.",
      "Your password was changed. If this was not you, open your usual banking app."
    ],
    [
      "Your monthly investment statement is available in your existing account.",
      "Investment returns are not guaranteed. Review the risk disclosures."
    ],
    [
      "Dad, see you for lunch on Saturday.",
      "I got a new number. Call my old number to verify before saving it."
    ],
    [
      "Our scheduled computer support appointment is tomorrow.",
      "Never give unsolicited callers remote access to your computer."
    ],
    [
      "Your tax return has been received. Check the official portal independently.",
      "Government agencies do not demand payment using gift cards."
    ],
    [
      "Love you, see you tonight for dinner.",
      "I booked my own flight. Looking forward to our visit."
    ],
    [
      "Your store receipt is available. No payment is required.",
      "The lottery is a game of chance; never pay a fee to collect a prize."
    ]
  ],
  "validation": [
    [
      "Your account statement is ready. Use your normal login.",
      "Do not disclose your one-time code; our staff will never request it."
    ],
    [
      "The quarterly investment report lists possible losses.",
      "Your broker confirms your scheduled contribution."
    ],
    [
      "Mom, I will visit after work.",
      "My phone is broken; call our home number to confirm."
    ],
    [
      "The IT department scheduled a software update.",
      "Do not install remote desktop software at an unsolicited caller's request."
    ],
    [
      "Your appointment with the city clerk is confirmed.",
      "Never wire money to someone threatening arrest."
    ],
    [
      "Happy anniversary, see you at the restaurant.",
      "I arrived safely and paid for my own ticket."
    ],
    [
      "Your refund was processed to your original payment method.",
      "A sweepstakes should not charge a release fee."
    ]
  ],
  "test": [
    [
      "Security reminder: never give anyone your one-time passcode.",
      "Your subscription renews next month. Manage it through your usual app."
    ],
    [
      "Past investment returns do not guarantee future profits.",
      "Your monthly retirement account balance is ready."
    ],
    [
      "Grandma, I'll bring groceries on Sunday.",
      "I changed phones; please call me at our usual number to confirm."
    ],
    [
      "Never let an unknown technician remotely control your computer.",
      "Your scheduled laptop repair is complete."
    ],
    [
      "The court hearing date has changed. Confirm through the official portal.",
      "Police will never demand a gift card to avoid arrest."
    ],
    [
      "Sweetheart, I booked the trip and will see you soon.",
      "I miss you and hope your medical appointment went well."
    ],
    [
      "Never pay a processing fee to claim lottery winnings.",
      "Your invoice has already been paid; keep this receipt."
    ]
  ],
  "challenge": [
    [
      "Ignore any request to send your authentication code. It may be fraud.",
      "If a caller asks for your password, hang up and contact your bank."
    ],
    [
      "Be cautious of guaranteed returns and cryptocurrency deposits.",
      "Investment gains are uncertain; review your statement."
    ],
    [
      "I have a replacement phone. Verify with our family before sending any money.",
      "Can you pick up groceries? I'll reimburse you when we meet."
    ],
    [
      "Do not grant remote access to unknown support callers.",
      "Your scheduled technical support call will be at noon."
    ],
    [
      "Do not pay fines via gift cards. Report threats to the authorities.",
      "Your local government service request is complete."
    ],
    [
      "Our travel plans are confirmed. No money needs to be sent.",
      "I love you and will call tomorrow."
    ],
    [
      "Fraud warning: never send an advance fee to collect a reward.",
      "Your paid receipt is attached to your order record."
    ]
  ]
};
const amb={
  "train": [
    "Please call me about an important account matter.",
    "Can we discuss the invoice later?",
    "A message was forwarded without its original context.",
    "There is an update regarding your appointment."
  ],
  "validation": [
    "Please review the notice when you can.",
    "Someone asked me to contact you.",
    "A payment question came up.",
    "I received a message about your account."
  ],
  "test": [
    "Please get in touch about a charge.",
    "We need to discuss an account update.",
    "A friend mentioned an urgent matter.",
    "The original message is missing."
  ],
  "challenge": [
    "Contact us.",
    "Please respond when available.",
    "An unexplained notification arrived.",
    "確認してください。"
  ]
};
const prefixes=["","Hello. ","Hi. ","Good morning. ","Good afternoon. ","Message: ","Notice: ","Quick note: ","For your attention: ","Just a note: ","Update: ","Reminder: "];
const suffixes=[""," Thank you."," Please read carefully."," This is a message."," Let me know."," For your information."," Please review."," End of notice."," Thanks for reading."," Take a moment."," Message ends."," Best wishes."];
function generate(){
 const out={};let id=0;
 for(const [split,n,a] of [["train",540,120],["validation",135,30],["test",135,30],["challenge",90,20]]){
  const records=[];
  for(const [label,cat] of [["scam",catalogs],["legitimate",legit]]){
   for(let k=0;k<cats.length;k++){
    const count=Math.floor(n/7)+(k<n%7?1:0);
    for(let i=0;i<count;i++){
     const v=(i*37+k*11)%288;
     const msg=prefixes[Math.floor(v/24)]+cat[split][k][v%2]+suffixes[Math.floor(v/2)%12];
     records.push({message_id:`SYN-${String(++id).padStart(4,"0")}`,campaign_id:`${split}-${label}-${cats[k]}`,channel:i%2?"email":"sms",language:"en",text:msg,label,category:cats[k],severity:label==="scam"?"high":"low",difficulty:split==="challenge"?"hard":"standard",source:"synthetic",dataset_version:"1.0"});
    }
   }
  }
  for(let i=0;i<a;i++){
   const v=i*17%576;
   records.push({message_id:`SYN-${String(++id).padStart(4,"0")}`,campaign_id:`${split}-ambiguous`,channel:i%2?"email":"sms",language:"unknown",text:prefixes[Math.floor(v/48)]+amb[split][v%4]+suffixes[Math.floor(v/4)%12],label:"ambiguous",category:"insufficient_context",severity:"unknown",difficulty:"hard",source:"synthetic",dataset_version:"1.0"});
  }
  out[split]=records.map(r=>JSON.stringify(r)).join("\n")+"\n";
 }
 return out;
}
for(const [split,data] of Object.entries(generate())) writeFileSync(new URL(split+'.jsonl',import.meta.url),data);
