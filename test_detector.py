"""PhishGuard X — Detector Engine Unit Tests"""
import sys
sys.path.insert(0, 'd:/Hackathon-2/PhishGuardX')

from detector import PhishingDetector, validate_url

d = PhishingDetector()

errors = []

def test(name, condition, detail=""):
    if condition:
        print(f"  ✓ {name}")
    else:
        print(f"  ✗ {name} — FAILED {detail}")
        errors.append(name)

# Test 1: Safe URL
r1 = d.analyze("https://www.google.com")
test("Safe URL score <= 15", r1["score"] <= 15, str(r1["score"]))
test("Safe URL threat text", r1["threat_text"] == "Safe", r1["threat_text"])
test("Safe URL findings empty", len(r1["findings"]) == 0, str(len(r1["findings"])))

# Test 2: High risk (HTTP + keywords + suspicious TLD)
r2 = d.analyze("http://login.secure-bank.tk")
test("High risk score >= 50", r2["score"] >= 50, str(r2["score"]))
test("High risk threat Medium or higher", r2["threat_text"] in ("Medium", "High", "Critical"), r2["threat_text"])
test("High risk has findings", len(r2["findings"]) >= 2, str(len(r2["findings"])))
has_http = any("HTTP" in f["text"] for f in r2["findings"])
has_tld = any("suspicious" in f["text"].lower() for f in r2["findings"])
test("High risk has HTTP finding", has_http)
test("High risk has TLD finding", has_tld)

# Test 3: IP address URL
r3 = d.analyze("http://192.168.1.1/login")
test("IP address score >= 40", r3["score"] >= 40, str(r3["score"]))
has_ip = any("IP address" in f["text"] for f in r3["findings"])
test("IP address finding detected", has_ip)

# Test 4: URL shortener
r4 = d.analyze("https://bit.ly/3xample")
test("Shortener has findings", len(r4["findings"]) >= 1, str(len(r4["findings"])))
has_short = any("shortening" in f["text"] for f in r4["findings"])
test("Shortener finding detected", has_short)

# Test 5: Long URL
r5 = d.analyze("https://example.com/" + "a" * 80)
test("Long URL has findings", len(r5["findings"]) >= 1, str(len(r5["findings"])))
has_long = any("long" in f["text"] for f in r5["findings"])
test("Long URL finding detected", has_long)

# Test 6: @ symbol in URL
r6 = d.analyze("https://real-site.com@evil.com")
has_at = any("@" in f["text"] for f in r6["findings"])
test("@ symbol finding detected", has_at)

# Test 7: Empty URL — should still return error via validate_url path
r7 = d.analyze("")
test("Empty URL returns error key", "error" in r7, str(r7.keys()))

# Test 8: Invalid URL (no dots)
r8 = d.analyze("not a url")
test("Invalid URL returns error key", "error" in r8, str(r8.keys()))

# Test 9: Excessive hyphens
r9 = d.analyze("https://secure-login-verify-account.example.com")
has_hyphen = any("hyphen" in f["text"] for f in r9["findings"])
test("Hyphen finding detected", has_hyphen)

# Test 10: Subdomain detection
r10 = d.analyze("https://a.b.c.d.e.example.com")
has_sub = any("subdomain" in f["text"] for f in r10["findings"])
test("Subdomain finding detected (5+ subdomains)", has_sub)

# Test 11: validate_url standalone
v1 = validate_url("https://example.com")
test("validate_url valid returns URL", v1 == "https://example.com", str(v1))
v2 = validate_url("")
test("validate_url empty returns error", isinstance(v2, str) and "Please" in v2, str(v2))
v3 = validate_url("no-dot")
test("validate_url no dot returns error", isinstance(v3, str) and "Invalid" in v3, str(v3))

# Test 12: Recommendation text length
r12 = d.analyze("http://phishing-login.secure-bank.tk/verify-account")
test("Recommendation is not empty", len(r12["recommendation"]) > 50)
test("Recommendation has actionable tips", "Recommended actions" in r12["recommendation"])

print()
if errors:
    print(f"FAILED: {len(errors)} test(s) failed:")
    for e in errors:
        print(f"  - {e}")
    sys.exit(1)
else:
    print("ALL DETECTOR ENGINE TESTS PASSED ✓")
