import re


SUSPICIOUS_WORDS = [
    "urgent",
    "verify",
    "verification",
    "account suspended",
    "account blocked",
    "click here",
    "password",
    "otp",
    "one time password",
    "bank",
    "payment",
    "refund",
    "prize",
    "winner",
    "claim",
    "limited time",
    "confirm your account",
]


def scan_email(email_text):
    text = email_text.lower()

    score = 0
    reasons = []

    # Suspicious phrases
    found = []

    for word in SUSPICIOUS_WORDS:
        if word in text:
            found.append(word)

    if found:
        score += min(45, len(found) * 7)
        reasons.append(
            "Suspicious phrases detected: " + ", ".join(found)
        )

    # URLs
    urls = re.findall(r"https?://[^\s]+", email_text)

    if urls:
        score += min(30, len(urls) * 10)
        reasons.append(f"{len(urls)} link(s) found in the message.")

    # Email asking for OTP/password
    if "otp" in text or "one time password" in text:
        score += 15
        reasons.append("Message appears to request or mention an OTP.")

    if "password" in text:
        score += 15
        reasons.append("Message mentions a password.")

    # Urgency
    urgency_words = ["urgent", "immediately", "now", "within 24 hours"]

    if any(word in text for word in urgency_words):
        score += 10
        reasons.append("Urgency or pressure language detected.")

    score = min(score, 100)

    if score >= 70:
        threat = "PHISHING"
        level = "HIGH"
    elif score >= 40:
        threat = "SUSPICIOUS"
        level = "MEDIUM"
    else:
        threat = "LIKELY SAFE"
        level = "LOW"

    if not reasons:
        reasons.append("No major phishing indicators were detected by the basic email scanner.")

    return {
        "risk_score": score,
        "threat": threat,
        "level": level,
        "urls_found": urls,
        "reasons": reasons,
    }
