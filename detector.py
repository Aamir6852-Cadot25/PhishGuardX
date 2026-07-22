"""
PhishGuard X — Phishing Detection Engine
==========================================
Rule-based URL analysis engine that evaluates URLs against multiple security
indicators, calculates a risk score (0–100), classifies the threat level, and
generates actionable security recommendations.

Usage:
    from detector import PhishingDetector
    detector = PhishingDetector()
    result = detector.analyze("http://suspicious-login.example.com")
"""

import re
from urllib.parse import urlparse


# ---------------------------------------------------------------------------
# 1. Constants — risk weights, keyword lists, TLD / shortener sets
# ---------------------------------------------------------------------------

# Suspicious keywords commonly found in phishing URLs
SUSPICIOUS_KEYWORDS = [
    "login", "verify", "update", "account", "secure",
    "bank", "paypal", "free", "prize", "gift",
    "signin", "password", "auth", "confirm", "reset",
    "credential", "wallet", "bonus", "refund", "support",
]

# Top-level domains often associated with malicious registrations
SUSPICIOUS_TLDS = {
    ".tk", ".ml", ".ga", ".cf", ".gq",          # Free TLDs (Freenom)
    ".xyz", ".top", ".loan", ".work", ".click",
    ".download", ".review", ".party", ".racing",
}

# Known URL shortener domains (non-exhaustive)
URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "tiny.cc", "goo.gl",
    "ow.ly", "is.gd", "buff.ly", "shorturl.at",
    "t.co", "cli.gs", "tr.im", "v.gd",
    "cutt.ly", "short.link", "rb.gy", "bl.ink",
}

# Homograph attack — characters that look like Latin letters but are Unicode
HOMOGRAPH_CHARACTERS = {
    "а": "a",  # Cyrillic
    "е": "e",  # Cyrillic
    "о": "o",  # Cyrillic
    "р": "p",  # Cyrillic
    "с": "c",  # Cyrillic
    "у": "y",  # Cyrillic
    "х": "x",  # Cyrillic
    "і": "i",  # Cyrillic
    "ј": "j",  # Cyrillic
    "օ": "o",  # Armenian
    "０": "0",  # Fullwidth
    "１": "1",  # Fullwidth
    "２": "2",  # Fullwidth
    "３": "3",  # Fullwidth
    "４": "4",  # Fullwidth
    "５": "5",  # Fullwidth
    "６": "6",  # Fullwidth
    "７": "7",  # Fullwidth
    "８": "8",  # Fullwidth
    "９": "9",  # Fullwidth
}

# Fake login patterns — common brand impersonation
FAKE_LOGIN_PATTERNS = [
    r"(?:secure|account|login|signin|verify|update)\-?(?:google|paypal|facebook|microsoft|apple|amazon|netflix|instagram)",
    r"(?:google|paypal|facebook|microsoft|apple|amazon|netflix|instagram)\-?(?:secure|account|login|signin|verify|update)",
    r"signin|login|logon|auth|authenticate",
]

# Email phishing language indicators
EMAIL_PHISHING_KEYWORDS = [
    "urgent", "immediate action", "account suspended", "verify now",
    "click here", "login now", "update your account", "security alert",
    "unusual activity", "confirm your identity", "password expired",
    "limited time", "act now", "your account will be closed",
    "verify your email", "confirm payment", "claim your prize",
    "you have won", "congratulations", "exclusive offer",
    "requested", "attached invoice", "please find attached",
    "account verification required", "suspicious login attempt",
    "unauthorized access", "security measure", "identity theft",
    "reactivate your account", "billing information", "payment failed",
    "your order", "tracking number", "delivery notification",
]

# Scoring weights for each detection rule
WEIGHTS = {
    "http_instead_of_https":    25,
    "suspicious_keywords":      15,
    "long_url":                 10,
    "at_symbol":                15,
    "multiple_hyphens":         10,
    "excessive_subdomains":     10,
    "ip_address":               20,
    "suspicious_tld":           10,
    "url_shortener":            20,
    "homograph_attack":         20,
    "fake_login_url":           15,
    "encoded_url":              10,
    "email_phishing_language":  15,
}

# Maximum risk score
MAX_SCORE = 100


# ---------------------------------------------------------------------------
# 2. URL validation helper
# ---------------------------------------------------------------------------

def validate_url(url: str) -> str or None:
    """
    Validate and normalise a URL string.

    Returns the trimmed URL on success, or an error message string on failure.
    """
    if not url or not url.strip():
        return "Please enter a URL."

    url = url.strip()

    # Add scheme if missing so urlparse works correctly
    if not url.startswith(("http://", "https://")):
        url = "http://" + url

    parsed = urlparse(url)

    # Must have a network location (netloc)
    if not parsed.netloc:
        return "Invalid URL format. Please enter a valid URL (e.g., https://example.com)."

    # Must have at least one dot in the domain (basic sanity)
    if "." not in parsed.netloc:
        return "Invalid domain. Please enter a complete URL (e.g., https://example.com)."

    # Reject obviously malformed input
    if len(parsed.netloc) > 253:
        return "Domain name is too long. Please enter a shorter URL."

    return url


# ---------------------------------------------------------------------------
# 3. Individual detection rules
# ---------------------------------------------------------------------------

def _check_https(url: str, parsed: urlparse) -> list:
    """Check if the URL uses HTTPS instead of HTTP."""
    findings = []
    if parsed.scheme == "http":
        findings.append({
            "text": "URL uses HTTP instead of HTTPS — data may be transmitted insecurely",
            "type": "danger",
            "weight": WEIGHTS["http_instead_of_https"],
        })
    return findings


def _check_suspicious_keywords(url: str, parsed: urlparse) -> list:
    """Check for suspicious keywords in the URL path and domain."""
    findings = []
    lower_url = url.lower()
    matched = [kw for kw in SUSPICIOUS_KEYWORDS if kw in lower_url]

    if matched:
        # Show up to 5 matched keywords in the message
        keywords_str = ", ".join(matched[:5])
        findings.append({
            "text": f"URL contains suspicious keywords commonly used in phishing: {keywords_str}",
            "type": "warning",
            "weight": WEIGHTS["suspicious_keywords"],
        })
    return findings


def _check_url_length(url: str, parsed: urlparse) -> list:
    """Flag unusually long URLs (often used to hide malicious parameters)."""
    findings = []
    if len(url) > 75:
        findings.append({
            "text": f"Unusually long URL detected ({len(url)} characters) — may hide malicious parameters",
            "type": "warning",
            "weight": WEIGHTS["long_url"],
        })
    return findings


def _check_at_symbol(url: str, parsed: urlparse) -> list:
    """Check for '@' symbol used to obfuscate the real domain."""
    findings = []
    if "@" in parsed.path or "@" in parsed.query or "@" in parsed.netloc:
        findings.append({
            "text": "URL contains '@' symbol — commonly used to disguise the true destination domain",
            "type": "danger",
            "weight": WEIGHTS["at_symbol"],
        })
    return findings


def _check_hyphens(url: str, parsed: urlparse) -> list:
    """Check for excessive hyphens in the domain (typosquatting indicator)."""
    findings = []
    domain = parsed.netloc.split(":")[0]  # strip port if present
    hyphen_count = domain.count("-")
    if hyphen_count >= 3:
        findings.append({
            "text": f"Domain contains {hyphen_count} hyphens — often used to mimic legitimate domain names",
            "type": "warning",
            "weight": WEIGHTS["multiple_hyphens"],
        })
    return findings


def _check_subdomains(url: str, parsed: urlparse) -> list:
    """Detect excessive subdomain levels (common in obfuscation)."""
    findings = []
    domain = parsed.netloc.split(":")[0]
    parts = domain.split(".")
    # Subtract 1 for the TLD, and 1 for the main domain → that's subdomain count
    subdomain_count = len(parts) - 2 if len(parts) > 2 else 0
    if subdomain_count > 3:
        findings.append({
            "text": f"Excessive subdomains detected ({subdomain_count} levels) — potential domain obfuscation",
            "type": "warning",
            "weight": WEIGHTS["excessive_subdomains"],
        })
    return findings


def _check_ip_address(url: str, parsed: urlparse) -> list:
    """Check if the domain is an IP address instead of a named domain."""
    findings = []
    domain = parsed.netloc.split(":")[0]
    ip_pattern = re.compile(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$")
    if ip_pattern.match(domain):
        findings.append({
            "text": "URL uses an IP address instead of a domain name — common in direct phishing attacks",
            "type": "danger",
            "weight": WEIGHTS["ip_address"],
        })
    return findings


def _check_suspicious_tld(url: str, parsed: urlparse) -> list:
    """Flag URLs using TLDs frequently associated with malicious sites."""
    findings = []
    domain = parsed.netloc.split(":")[0].lower()
    for tld in SUSPICIOUS_TLDS:
        if domain.endswith(tld) or "." + tld.lstrip(".") in domain:
            findings.append({
                "text": f"URL uses a suspicious top-level domain ({tld}) — frequently abused by phishing campaigns",
                "type": "warning",
                "weight": WEIGHTS["suspicious_tld"],
            })
            break
    return findings


def _check_url_shortener(url: str, parsed: urlparse) -> list:
    """Detect known URL shortener services that can mask the final destination."""
    findings = []
    domain = parsed.netloc.split(":")[0].lower()
    for shortener in URL_SHORTENERS:
        if shortener in domain:
            findings.append({
                "text": f"URL uses a known shortening service ({shortener}) — destination may be obscured",
                "type": "info",
                "weight": WEIGHTS["url_shortener"],
            })
            break
    return findings


def _check_homograph_attack(url: str, parsed: urlparse) -> list:
    """Detect homograph attacks using lookalike Unicode characters."""
    findings = []
    domain = parsed.netloc.split(":")[0]
    for char, latin in HOMOGRAPH_CHARACTERS.items():
        if char in domain:
            findings.append({
                "text": f"Domain contains homograph character '{char}' (looks like '{latin}') — possible spoofing attack",
                "type": "danger",
                "weight": WEIGHTS["homograph_attack"],
            })
            break
    return findings


def _check_fake_login_url(url: str, parsed: urlparse) -> list:
    """Detect URLs mimicking legitimate login pages of known brands."""
    findings = []
    lower_url = url.lower()
    for pattern in FAKE_LOGIN_PATTERNS:
        if re.search(pattern, lower_url):
            findings.append({
                "text": "URL pattern matches known fake login page structure — possible brand impersonation",
                "type": "danger",
                "weight": WEIGHTS["fake_login_url"],
            })
            break
    return findings


def _check_encoded_url(url: str, parsed: urlparse) -> list:
    """Detect heavily encoded/obfuscated URLs."""
    findings = []
    # Count percent-encoded characters
    encoded_count = url.count("%")
    if encoded_count > 5:
        findings.append({
            "text": f"URL contains {encoded_count} percent-encoded characters — may be obfuscating malicious content",
            "type": "warning",
            "weight": WEIGHTS["encoded_url"],
        })
    return findings


def analyze_email_content(email_body: str, subject: str = "") -> dict:
    """
    Analyze email content for phishing indicators.

    Args:
        email_body: The full text of the email.
        subject: The email subject line (optional).

    Returns:
        A dictionary with keys: score, threat_text, threat_class, findings, recommendation
    """
    findings = []
    total_score = 0
    combined_text = f"{subject} {email_body}".lower()

    # Check for phishing keywords
    matched_keywords = [kw for kw in EMAIL_PHISHING_KEYWORDS if kw in combined_text]
    if matched_keywords:
        keywords_str = ", ".join(matched_keywords[:5])
        findings.append({
            "text": f"Email contains phishing language indicators: {keywords_str}",
            "type": "warning",
            "weight": WEIGHTS["email_phishing_language"],
        })
        total_score += WEIGHTS["email_phishing_language"]

    # Check for urgency indicators
    urgency_count = sum(1 for kw in ["urgent", "immediately", "as soon as possible", "act now", "limited time"] if kw in combined_text)
    if urgency_count >= 2:
        findings.append({
            "text": f"Email contains {urgency_count} urgency indicators — common in social engineering attacks",
            "type": "warning",
            "weight": 10,
        })
        total_score += 10

    # Check for mismatched sender patterns
    if "verify your account" in combined_text or "confirm your identity" in combined_text:
        findings.append({
            "text": "Email requests identity verification — common credential harvesting tactic",
            "type": "danger",
            "weight": 15,
        })
        total_score += 15

    # Check for suspicious links mentioned
    link_count = combined_text.count("http")
    if link_count > 3:
        findings.append({
            "text": f"Email contains {link_count} links — excessive linking is common in phishing emails",
            "type": "info",
            "weight": 5,
        })
        total_score += 5

    # Clamp score
    total_score = min(max(total_score, 0), MAX_SCORE)
    threat_text, threat_class = classify_threat(total_score)
    recommendation = generate_recommendation(total_score, findings)

    return {
        "score": total_score,
        "threat_text": threat_text,
        "threat_class": threat_class,
        "findings": [{"text": f["text"], "type": f["type"]} for f in findings],
        "recommendation": recommendation,
    }


# ---------------------------------------------------------------------------
# 4. Threat classification & recommendation generation
# ---------------------------------------------------------------------------

def classify_threat(score: int) -> tuple:
    """
    Given a risk score (0–100), return (threat_text, threat_class).

    Threat levels:
        0–15   → Safe
       16–35   → Low
       36–55   → Medium
       56–75   → High
       76–100  → Critical
    """
    if score <= 15:
        return "Safe", "safe"
    elif score <= 35:
        return "Low", "low"
    elif score <= 55:
        return "Medium", "medium"
    elif score <= 75:
        return "High", "high"
    else:
        return "Critical", "critical"


def generate_recommendation(score: int, findings: list) -> str:
    """
    Generate a user-friendly security recommendation based on the risk score
    and the number / severity of findings.
    """
    base_recommendations = {
        "Safe": (
            "This URL appears to be safe. No significant phishing indicators were detected. "
            "However, always verify the source before clicking any link."
        ),
        "Low": (
            "Low risk detected. Exercise normal caution. "
            "Verify the URL matches the expected domain and look for any unusual elements "
            "before proceeding."
        ),
        "Medium": (
            "Medium risk detected. Proceed with caution. "
            "Double-check the URL carefully and consider contacting the sender through "
            "a different communication channel to verify authenticity."
        ),
        "High": (
            "High risk — this URL shows multiple indicators of a phishing attempt. "
            "Do not enter any personal information. Report this URL to your security team immediately."
        ),
        "Critical": (
            "CRITICAL — this URL is very likely malicious. "
            "Do not click or interact with it. Immediately report this to your "
            "IT security department or system administrator."
        ),
    }

    threat_text, _ = classify_threat(score)

    # Build actionable tips based on actual findings
    tips = []
    has_danger = any(f["type"] == "danger" for f in findings)
    has_warning = any(f["type"] == "warning" for f in findings)

    if has_danger:
        tips.append("Avoid entering personal or financial information on unsecured pages.")
    if has_warning:
        tips.append("Verify the domain name carefully — look for misspellings or unusual characters.")
    if score >= 55:
        tips.append("Contact the alleged sender via a known phone number or official website to verify.")
    if score >= 35:
        tips.append("Enable two-factor authentication on all important accounts as an extra security layer.")

    recommendation = base_recommendations[threat_text]

    if tips:
        recommendation += "\n\nRecommended actions:\n• " + "\n• ".join(tips)

    return recommendation


# ---------------------------------------------------------------------------
# 5. Main PhishingDetector class
# ---------------------------------------------------------------------------

class PhishingDetector:
    """
    A modular rule-based phishing detection engine.

    Example:
        >>> detector = PhishingDetector()
        >>> result = detector.analyze("http://login.secure-bank.tk")
        >>> result["score"]
        75
        >>> result["threat_text"]
        'High'
    """

    def __init__(self):
        # Ordered list of rule functions to run
        self.rules = [
            _check_https,
            _check_suspicious_keywords,
            _check_url_length,
            _check_at_symbol,
            _check_hyphens,
            _check_subdomains,
            _check_ip_address,
            _check_suspicious_tld,
            _check_url_shortener,
            _check_homograph_attack,
            _check_fake_login_url,
            _check_encoded_url,
        ]

    def analyze(self, url: str) -> dict:
        """
        Analyze a URL against all detection rules.

        Args:
            url: The URL string to analyze.

        Returns:
            A dictionary with keys:
                url              — The original submitted URL
                score            — Risk score 0–100
                threat_text      — Safe / Low / Medium / High / Critical
                threat_class     — CSS-safe class name matching threat level
                domain_rep       — Domain reputation description
                ssl_validity     — SSL status description
                findings         — List of { text, type, weight } dicts
                recommendation   — Human-readable security guidance
        """
        # --- Validate input ---
        validated = validate_url(url)
        if isinstance(validated, str) and (
            validated.startswith("Please") or validated.startswith("Invalid")
        ):
            # Validation failed — return error structure
            return {
                "url": url,
                "error": validated,
                "score": 0,
                "threat_text": "Error",
                "threat_class": "error",
                "domain_rep": "—",
                "ssl_validity": "—",
                "findings": [],
                "recommendation": validated,
            }

        target_url = validated if isinstance(validated, str) else url
        parsed = urlparse(target_url)

        # --- Run all detection rules ---
        all_findings = []
        total_score = 0

        for rule in self.rules:
            findings = rule(target_url, parsed)
            for f in findings:
                all_findings.append(f)
                total_score += f["weight"]

        # Clamp score to 0–100
        total_score = min(max(total_score, 0), MAX_SCORE)

        # --- Classify threat level ---
        threat_text, threat_class = classify_threat(total_score)

        # --- Domain reputation & SSL ---
        if parsed.scheme == "https":
            ssl_validity = "Valid"
            domain_rep = "Good" if total_score < 30 else ("Fair" if total_score < 60 else "Poor")
        else:
            ssl_validity = "Not Detected"
            domain_rep = "Unknown" if total_score < 30 else "Poor"

        # --- Generate recommendation ---
        recommendation = generate_recommendation(total_score, all_findings)

        return {
            "url": target_url,
            "score": total_score,
            "threat_text": threat_text,
            "threat_class": threat_class,
            "domain_rep": domain_rep,
            "ssl_validity": ssl_validity,
            "findings": [
                {"text": f["text"], "type": f["type"]}
                for f in all_findings
            ],
            "recommendation": recommendation,
        }
