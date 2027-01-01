import re
import ipaddress
from urllib.parse import urlparse

SUSPICIOUS_WORDS = [
    "login",
    "verify",
    "account",
    "password",
    "secure",
    "update",
    "confirm",
    "booking",
    "wallet",
    "signin"
]

SHORTENER_DOMAINS = [
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "is.gd",
    "cutt.ly",
    "rebrand.ly",
    "ow.ly",
    "shorturl.at"
]


def analyze_url(url):

    url = url.strip()

    if not url:
        return {
            "risk_score": 0,
            "risk_level": "Invalid URL",
            "reasons": ["Please enter a URL."]
        }

    # Add a default scheme if missing
    if not re.match(r"^https?://", url, re.IGNORECASE):
        url = "http://" + url

    try:
        parsed = urlparse(url)
        hostname = parsed.hostname

        if not hostname:
            raise ValueError("Invalid hostname")

        hostname = hostname.lower()

    except ValueError:
        return {
            "risk_score": 0,
            "risk_level": "Invalid URL",
            "reasons": ["The URL format is invalid."]
        }

    score = 0
    reasons = []

    # 1. Check HTTPS
    if parsed.scheme == "http":
        score += 15
        reasons.append("Website does not use HTTPS.")

   #
    # 2. Check IP address
    is_ip = False

    try:
        ipaddress.ip_address(hostname)
        is_ip = True
        score += 25
        reasons.append(
            "URL uses an IP address instead of a domain."
        )
    except ValueError:
        pass


    # 3. Check suspicious @ symbol
    if "@" in parsed.netloc:
        score += 25
        reasons.append("URL contains an @ symbol.")

    # 4. Check URL length
    if len(url) > 100:
        score += 10
        reasons.append("URL is unusually long.")

    # 5. Check suspicious keywords
    found_words = [
        word for word in SUSPICIOUS_WORDS
        if word in url.lower()
    ]

    if found_words:
        score += min(len(found_words) * 5, 20)
        reasons.append(
            "Suspicious keywords found: "
            + ", ".join(found_words)
        )

            #. Check URL shorteners
    if any(
        hostname == domain or hostname.endswith("." + domain)
        for domain in SHORTENER_DOMAINS
    ):
        score += 15
        reasons.append(
            "URL uses a recognised URL-shortening service."
        )

    # 6. Check subdomains
    if not is_ip and len(hostname.split(".")) > 3:
         score += 15
         reasons.append("URL contains many subdomains.")

    # 7. Check punycode
    if "xn--" in hostname:
        score += 20
        reasons.append("Domain contains a punycode label.")

    score = min(score, 100)

    # Determine risk level
    if score >= 50:
        risk_level = "High Risk"
    elif score >= 25:
        risk_level = "Suspicious"
    else:
        risk_level = "Low Risk"

    if not reasons:
        reasons.append(
            "No suspicious indicators were detected."
        )

    return {
        "risk_score": score,
        "risk_level": risk_level,
        "reasons": reasons
    }