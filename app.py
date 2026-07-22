from flask import Flask, render_template, request, jsonify
from datetime import datetime, timezone

from detector import PhishingDetector, validate_url, analyze_email_content

app = Flask(__name__)

# Instantiate the detector once (reused across requests)
detector = PhishingDetector()

# Service metadata
SERVICE_VERSION = "1.1.0"
SERVICE_NAME = "PhishGuard X"


@app.route("/")
def home():
    return render_template("index.html")


@app.route("/analyze-url", methods=["GET", "POST"])
def analyze_url():
    if request.method == "GET":
        return render_template("analyze-url.html")

    # --- POST: Run phishing analysis ---
    try:
        data = request.get_json(silent=True)
        if not data or "url" not in data:
            return jsonify({"error": "No URL provided. Please enter a URL to analyze."}), 400

        url = data["url"].strip()

        # Validate
        validation_error = validate_url(url)
        if isinstance(validation_error, str) and (
            validation_error.startswith("Please") or validation_error.startswith("Invalid")
        ):
            return jsonify({"error": validation_error}), 400

        # Run detection engine
        result = detector.analyze(url)

        return jsonify(result), 200

    except Exception as e:
        return jsonify({"error": f"An unexpected error occurred: {str(e)}"}), 500


# =========================================================================
# BROWSER EXTENSION API ENDPOINTS
# =========================================================================


@app.route("/api/status", methods=["GET"])
def api_status():
    """
    Health check endpoint for the browser extension.

    Returns service status, version, and current timestamp.
    Used by the extension to verify connectivity on startup.
    """
    return jsonify({
        "status": "ok",
        "version": SERVICE_VERSION,
        "service": SERVICE_NAME,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }), 200


@app.route("/api/analyze-url", methods=["POST"])
def api_analyze_url():
    """
    Analyze a single URL for phishing indicators.

    Request body (JSON):
        { "url": "https://example.com" }

    Returns (JSON):
        {
            "url": "...",
            "score": 0-100,
            "threat_text": "Safe|Low|Medium|High|Critical",
            "threat_class": "safe|low|medium|high|critical",
            "domain_rep": "Good|Fair|Poor|Unknown",
            "ssl_validity": "Valid|Not Detected",
            "findings": [...],
            "recommendation": "..."
        }
    """
    try:
        data = request.get_json(silent=True)
        if not data or "url" not in data:
            return jsonify({"error": "No URL provided. Please include a 'url' field in the request."}), 400

        url = data["url"].strip()
        if not url:
            return jsonify({"error": "URL cannot be empty."}), 400

        validation_error = validate_url(url)
        if isinstance(validation_error, str) and (
            validation_error.startswith("Please") or validation_error.startswith("Invalid")
        ):
            return jsonify({"error": validation_error}), 400

        result = detector.analyze(url)

        return jsonify(result), 200

    except Exception as e:
        return jsonify({"error": f"Analysis failed: {str(e)}"}), 500


@app.route("/api/analyze-email", methods=["POST"])
def api_analyze_email():
    """
    Analyze email content for phishing indicators.

    Request body (JSON):
        {
            "email_body": "Full email text content...",
            "subject": "Email subject line (optional)"
        }

    Returns (JSON):
        {
            "score": 0-100,
            "threat_text": "Safe|Low|Medium|High|Critical",
            "threat_class": "safe|low|medium|high|critical",
            "findings": [...],
            "recommendation": "..."
        }
    """
    try:
        data = request.get_json(silent=True)
        if not data:
            return jsonify({"error": "No data provided. Include 'email_body' in the request."}), 400

        email_body = data.get("email_body", "").strip()
        if not email_body:
            return jsonify({"error": "Email body is required and cannot be empty."}), 400

        subject = data.get("subject", "").strip()

        # Validate input length to prevent abuse
        if len(email_body) > 50000:
            return jsonify({"error": "Email body exceeds maximum length (50,000 characters)."}), 400
        if len(subject) > 1000:
            return jsonify({"error": "Email subject exceeds maximum length (1,000 characters)."}), 400

        result = analyze_email_content(email_body, subject)

        return jsonify(result), 200

    except Exception as e:
        return jsonify({"error": f"Email analysis failed: {str(e)}"}), 500


# =========================================================================
# ERROR HANDLERS
# =========================================================================


@app.errorhandler(404)
def not_found(e):
    """Handle 404 errors with a JSON response for API routes."""
    if request.path.startswith("/api/"):
        return jsonify({"error": "Endpoint not found."}), 404
    return render_template("index.html"), 404


@app.errorhandler(405)
def method_not_allowed(e):
    """Handle 405 errors with a JSON response for API routes."""
    if request.path.startswith("/api/"):
        return jsonify({"error": "Method not allowed."}), 405
    return render_template("index.html"), 405


@app.errorhandler(500)
def server_error(e):
    """Handle 500 errors gracefully."""
    return jsonify({"error": "Internal server error. Please try again later."}), 500


if __name__ == "__main__":
    app.run(debug=False, use_reloader=False)
