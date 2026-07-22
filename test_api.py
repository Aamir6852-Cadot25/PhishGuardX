"""PhishGuard X — API Endpoint Integration Tests"""
import sys
import requests

BASE = 'http://127.0.0.1:5000'
errors = []

def test(name, condition, detail=""):
    if condition:
        print(f"  ✓ {name}")
    else:
        print(f"  ✗ {name} — FAILED {detail}")
        errors.append(name)

def api_test(name, method, endpoint, expected_status, json_data=None):
    try:
        if method == 'POST':
            r = requests.post(f'{BASE}{endpoint}', json=json_data)
        else:
            r = requests.get(f'{BASE}{endpoint}')
        
        status_ok = r.status_code == expected_status
        test(f"{name} (status {r.status_code})", status_ok, f"Expected {expected_status}")
        return r
    except requests.exceptions.ConnectionError:
        test(f"{name} — CONNECTION REFUSED", False)
        return None

print("=== PhishGuard X — API Integration Tests ===\n")

# Test 1: GET / returns HTML
r = api_test("GET /", "GET", "/", 200)
if r:
    test("GET / returns HTML", "text/html" in r.headers.get("Content-Type", ""))
    test("GET / contains PhishGuard X", "PhishGuard" in r.text)

# Test 2: GET /analyze-url returns HTML
r = api_test("GET /analyze-url", "GET", "/analyze-url", 200)
if r:
    test("GET /analyze-url contains form", "analyze-form" in r.text or "form" in r.text.lower())

# Test 3: POST /analyze-url — safe URL
r = api_test("POST safe URL", "POST", "/analyze-url", 200, {"url": "https://www.google.com"})
if r:
    j = r.json()
    test("Safe URL score <= 15", j["score"] <= 15, str(j["score"]))
    test("Safe URL threat is Safe", j["threat_text"] == "Safe", j["threat_text"])
    test("Safe URL has no findings", len(j["findings"]) == 0, str(len(j["findings"])))

# Test 4: POST /analyze-url — suspicious URL
r = api_test("POST suspicious URL", "POST", "/analyze-url", 200, {"url": "http://login.secure-bank.tk"})
if r:
    j = r.json()
    test("Suspicious URL score >= 40", j["score"] >= 40, str(j["score"]))
    test("Suspicious URL has findings", len(j["findings"]) >= 2, str(len(j["findings"])))
    test("Suspicious URL has recommendation", len(j.get("recommendation", "")) > 0)

# Test 5: POST /analyze-url — missing url field
r = api_test("POST missing url", "POST", "/analyze-url", 400, {})
if r:
    test("Missing url returns error", "error" in r.json())

# Test 6: POST /analyze-url — empty url
r = api_test("POST empty url", "POST", "/analyze-url", 400, {"url": ""})
if r:
    test("Empty url returns error", "error" in r.json())

# Test 7: POST /analyze-url — IP address URL
r = api_test("POST IP address URL", "POST", "/analyze-url", 200, {"url": "http://192.168.1.1/login"})
if r:
    j = r.json()
    test("IP URL score >= 40", j["score"] >= 40, str(j["score"]))
    has_ip = any("IP" in f["text"] for f in j["findings"])
    test("IP URL has IP finding", has_ip)

# Test 8: POST /analyze-url — URL shortener
r = api_test("POST URL shortener", "POST", "/analyze-url", 200, {"url": "https://bit.ly/3xample"})
if r:
    j = r.json()
    has_short = any("shortening" in f["text"] for f in j["findings"])
    test("Shortener has shortener finding", has_short)

# Test 9: POST /analyze-url — long URL
r = api_test("POST long URL", "POST", "/analyze-url", 200, {"url": "https://example.com/" + "a" * 80})
if r:
    j = r.json()
    has_long = any("long" in f["text"] for f in j["findings"])
    test("Long URL has long finding", has_long)

# Test 10: POST /analyze-url — @ symbol URL
r = api_test("POST @ symbol URL", "POST", "/analyze-url", 200, {"url": "https://real-site.com@evil.com"})
if r:
    j = r.json()
    has_at = any("@" in f["text"] for f in j["findings"])
    test("@ symbol URL has @ finding", has_at)

# Test 11: POST /analyze-url — excessive hyphens
r = api_test("POST excessive hyphens", "POST", "/analyze-url", 200, {"url": "https://secure-login-verify-account.example.com"})
if r:
    j = r.json()
    has_hyphen = any("hyphen" in f["text"] for f in j["findings"])
    test("Excessive hyphens has hyphen finding", has_hyphen)

# Test 12: POST /analyze-url — subdomain heavy
r = api_test("POST subdomain heavy", "POST", "/analyze-url", 200, {"url": "https://a.b.c.d.e.example.com"})
if r:
    j = r.json()
    has_sub = any("subdomain" in f["text"] for f in j["findings"])
    test("Subdomain heavy has subdomain finding", has_sub)

print()
if errors:
    print(f"FAILED: {len(errors)} test(s) failed:")
    for e in errors:
        print(f"  - {e}")
    sys.exit(1)
else:
    print("ALL API INTEGRATION TESTS PASSED ✓")
