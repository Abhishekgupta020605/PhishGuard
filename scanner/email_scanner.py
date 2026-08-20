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
    "security alert",
    "immediately"
]


def scan_email(email_text):

    text = email_text.lower()

    score = 0
    reasons = []

    found_words = []

    for word in SUSPICIOUS_WORDS:

        if word in text:

            found_words.append(word)

    if found_words:

        score += min(
            45,
            len(found_words) * 7
        )

        reasons.append(
            "Suspicious phrases detected: "
            + ", ".join(found_words)
        )

    # URLs
    urls = re.findall(
        r"https?://[^\s]+",
        email_text
    )

    if urls:

        score += min(
            30,
            len(urls) * 10
        )

        reasons.append(
            f"{len(urls)} link(s) detected in the message."
        )

    # OTP
    if (
        "otp" in text
        or "one time password" in text
    ):

        score += 15

        reasons.append(
            "OTP-related language detected."
        )

    # Password
    if "password" in text:

        score += 15

        reasons.append(
            "Password-related language detected."
        )

    # Urgency
    urgency = [
        "urgent",
        "immediately",
        "within 24 hours",
        "act now",
        "last warning"
    ]

    if any(
        word in text
        for word in urgency
    ):

        score += 10

        reasons.append(
            "Urgency or pressure language detected."
        )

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

        reasons.append(
            "No major phishing indicators were detected."
        )

    return {
        "risk_score": score,
        "threat": threat,
        "level": level,
        "reasons": reasons,
        "urls_found": urls
    }