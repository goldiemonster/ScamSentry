"""Reviewed static local warning templates. No message text, URLs or destinations."""
VERSION = "personal-alert-v1"
GUIDANCE = {
    "phishing": ("Possible request for private information", "Do not share passwords, codes or card details. Open the official service yourself."),
    "impersonation": ("Possible family impersonation", "Call your family member using a number you already know. Do not send money until you confirm the request."),
    "tech_support": ("Possible remote-access request", "Do not give control of your device. Contact technical support using a method you already trust."),
    "invoice": ("Possible payment-instruction change", "Confirm payment details with the supplier using a previously known contact."),
    "delivery": ("Possible delivery payment request", "Check the original order or official carrier app before paying."),
    "government": ("Possible coercive payment request", "Contact the agency independently. Do not pay in response to threats."),
    "investment": ("Possible investment scam", "Independently check the investment and firm before transferring money."),
    "romance": ("Possible personal payment scam", "Do not send money under pressure. Verify the circumstances independently."),
    "prize_payment": ("Possible advance-fee scam", "Do not pay unexpected fees to claim a prize."),
    "job": ("Possible employment payment request", "Check the employer independently before paying any fee."),
    "other": ("Request needs verification", "Do not act until you verify the request using a contact method you already trust."),
    "uncertain": ("Unable to assess", "There is not enough information. Independently verify any request for action."),
}
DISCLAIMER = "Warning signs are not proof of fraud. Sender identity is unverified. A missed warning does not mean a message is safe."
RECOVERY = "If you already sent money or shared account details, contact your bank or service provider using a trusted method. If you granted remote access, disconnect the affected device from the network and seek known technical support."


def decide(result):
    level = result["risk_level"]
    if level == "low":
        return None
    if level == "unable":
        return "P3", "uncertain"
    if level not in ("high", "medium"):
        raise ValueError("Unknown assessment level")
    priority = "P0" if level == "high" else "P1" if result["potential_harm"] == "high" else "P2"
    category = next((f["category"] for f in result["findings"] if f.get("category") in GUIDANCE), "other")
    return priority, category
