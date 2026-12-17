import re
from urllib.parse import urlparse

# 1. Urgency-related words
URGENT_PHRASES = [
    "act now",
    "urgent",
    "immediately",
    "within 24 hours",
    "limited time",
    "account suspended",
    "account blocked",
    "verify now",
    "final warning"
]

# 2. Money and prize-related words
MONEY_BAIT = [
    "you won",
    "winner",
    "claim your prize",
    "free gift",
    "cashback",
    "lottery",
    "refund",
    "investment opportunity",
    "guaranteed profit",
    "free prize",
    "claim your reward"
]

# 3. Sensitive information requests
CREDENTIAL_REQUESTS = [
    "password",
    "otp",
    "one time password",
    "pin",
    "cvv",
    "bank details",
    "card details",
    "login details"
]

# 4. Pressure-related words
PRESSURE_WORDS = [
    "click here",
    "click this link",
    "open this link",
    "share your otp",
    "send money",
    "pay now",
    "claim immediately"
]

# 5. Known URL shorteners
SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "is.gd",
    "cutt.ly",
    "rb.gy"
}

# 6. Domains that deserve extra caution
SUSPICIOUS_TLDS = {
    ".zip",
    ".top",
    ".click",
    ".work",
    ".country",
    ".gq",
    ".tk"
}


# Add warning to findings
def _add(matches, points, reason):
    matches.append({
        "points": points,
        "reason": reason
    })


# Main scam detection function
def analyze_content(content, scan_type):

    text = content.lower()
    findings = []

    # URL SCANNING
    if scan_type == "url":

        candidate = content.strip()

        if not re.match(r"^https?://", candidate, re.I):
            candidate = "https://" + candidate

        parsed = urlparse(candidate)
        host = (parsed.hostname or "").lower()

        if not host or "." not in host:
            _add(
                findings, 35,
                "The URL does not look like a valid public website address."
            )

        if parsed.scheme != "https":
            _add(
                findings, 10,
                "The link does not use HTTPS encryption."
            )

        if host in SHORTENERS:
            _add(
                findings, 25,
                "This is a shortened link, so its final destination is hidden."
            )

        if "@" in parsed.netloc:
            _add(
                findings, 25,
                "The URL contains an @ symbol, which can disguise its destination."
            )

        if host.count("-") >= 2 or len(host) > 35:
            _add(
                findings, 15,
                "The domain has unusual formatting or is unusually long."
            )

        if any(host.endswith(tld) for tld in SUSPICIOUS_TLDS):
            _add(
                findings, 15,
                "The domain uses a top-level domain that deserves extra caution."
            )

        if re.search(
            r"(login|verify|secure|account|update|bank|wallet)",
            host
        ):
            _add(
                findings, 10,
                "The domain contains words commonly used in account-verification lures."
            )

        if re.search(r"\d{5,}", host):
            _add(
                findings, 10,
                "The domain contains a long sequence of numbers."
            )

    # MESSAGE AND EMAIL SCANNING
    elif scan_type in ["message", "email"]:

        for phrase in URGENT_PHRASES:
            if phrase in text:
                _add(
                    findings, 12,
                    f"Urgency language detected: {phrase}."
                )

        for phrase in MONEY_BAIT:
            if phrase in text:
                _add(
                    findings, 15,
                    f"Prize, refund, or money-related lure detected: {phrase}."
                )

        for phrase in CREDENTIAL_REQUESTS:
            if phrase in text:
                _add(
                    findings, 20,
                    f"Sensitive information is mentioned: {phrase}."
                )

        for phrase in PRESSURE_WORDS:
            if phrase in text:
                _add(
                    findings, 12,
                    f"Pressure to click, share, or pay detected: {phrase}."
                )

        if re.search(r"https?://|www\.", text):
            _add(
                findings, 12,
                "The content includes a web link. Check its destination independently."
            )

        if (
            re.search(r"\b\d{4,8}\b", text)
            and any(word in text for word in ["otp", "code", "pin"])
        ):
            _add(
                findings, 15,
                "A code or OTP may be involved. Never share one with another person."
            )

    else:
        return {
            "error": "Invalid scan type"
        }

    # Calculate risk score
    score = min(
        100,
        sum(item["points"] for item in findings)
    )

    # Determine risk level
    if score >= 60:

        level = "High Risk"

        advice = (
            "Do not click links, reply, share codes, or make payments. "
            "Verify through the organisation's official app or website."
        )

    elif score >= 30:

        level = "Suspicious"

        advice = (
            "Pause and verify the sender and destination "
            "independently before taking action."
        )

    else:

        level = "Lower Risk"

        advice = (
            "No strong warning signs were detected by these basic checks. "
            "This does not prove the content is safe."
        )

    # If no warning signs are found
    if not findings:
        findings.append({
            "points": 0,
            "reason": "No matching warning patterns were detected."
        })

    # Return results to frontend
    return {
        "type": scan_type,
        "score": score,
        "level": level,
        "findings": findings,
        "advice": advice,
        "disclaimer": (
            "This prototype uses rule-based checks, "
            "not a definitive fraud verdict. "
            "Scammers can evade simple rules."
        )
    }