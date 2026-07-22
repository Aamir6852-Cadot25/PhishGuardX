<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <meta name="description" content="Analyze a suspicious URL for phishing threats — PhishGuard X URL Analysis Tool" />
  <title>URL Analysis — PhishGuard X</title>
  <link rel="stylesheet" href="{{ url_for('static', filename='style.css') }}" />
  <link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 36 36'%3E%3Cpath fill='%2300C2FF' d='M18 2L4 9v7c0 6.5 4.5 12.5 14 17 9.5-4.5 14-10.5 14-17V9L18 2zm0 3.3L28 11v5c0 4.8-3.3 9.5-10 13.2-6.7-3.7-10-8.4-10-13.2v-5l10-5.7z'/%3E%3Cpath fill='%2300C2FF' d='M16 20l-4-4 1.4-1.4L16 17.2l6.6-6.6L24 12l-8 8z'/%3E%3C/svg%3E" />
</head>
<body>

  <!-- ============================================================
       NAVIGATION
       ============================================================ -->
  <nav class="navbar scrolled" role="navigation" aria-label="Main navigation">
    <div class="container">
      <a href="/" class="nav-logo" aria-label="PhishGuard X Home">
        <svg viewBox="0 0 36 36" fill="none" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">
          <path d="M18 2L4 9v7c0 6.5 4.5 12.5 14 17 9.5-4.5 14-10.5 14-17V9L18 2z" fill="#00C2FF" opacity="0.9"/>
          <path d="M16 20l-4-4 1.4-1.4L16 17.2l6.6-6.6L24 12l-8 8z" fill="#fff"/>
          <path d="M18 2L4 9v7c0 6.5 4.5 12.5 14 17 9.5-4.5 14-10.5 14-17V9L18 2z" stroke="#00C2FF" stroke-width="0.5"/>
        </svg>
        <span class="logo-text">PhishGuard X</span>
      </a>
      <button class="menu-toggle" aria-label="Toggle menu" aria-expanded="false">
        <span></span>
        <span></span>
        <span></span>
      </button>
      <ul class="nav-links" role="menubar">
        <li role="none"><a href="/" role="menuitem">Home</a></li>
        <li role="none"><a href="/" role="menuitem">Features</a></li>
        <li role="none"><a href="/" role="menuitem">How It Works</a></li>
        <li role="none"><a href="/analyze-url" class="nav-cta" role="menuitem" aria-current="page">Analyze URL</a></li>
      </ul>
    </div>
  </nav>

  <!-- ============================================================
       ANALYZE URL — INPUT SECTION
       ============================================================ -->
  <section class="analyze-hero" id="analyze">
    <div class="container">
      <div class="analyze-header">
        <div class="analyze-badge">
          <span class="dot"></span>
          URL Security Analysis
        </div>
        <h1>Check a <span class="accent">Suspicious URL</span></h1>
        <p class="analyze-subtitle">
          Enter any URL below to analyze it for phishing, malware, and other security threats.
          Our AI engine and rule-based system provides a comprehensive risk assessment.
        </p>
      </div>
      <div class="analyze-form-card">
        <form class="analyze-form" id="url-form" autocomplete="off">
          <div class="input-group">
            <svg class="input-icon" width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
              <path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/>
              <path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/>
            </svg>
            <input type="url" id="url-input" class="url-input" placeholder="Enter a website URL (https://example.com)" required aria-label="URL to analyze" autofocus />
          </div>
          <button type="submit" class="btn btn-primary analyze-btn" id="analyze-btn">
            <span class="btn-text">Analyze URL</span>
            <span class="btn-loader" aria-hidden="true">
              <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round" class="spin">
                <line x1="12" y1="2" x2="12" y2="6"/><line x1="12" y1="18" x2="12" y2="22"/>
                <line x1="4.93" y1="4.93" x2="7.76" y2="7.76"/><line x1="16.24" y1="16.24" x2="19.07" y2="19.07"/>
                <line x1="2" y1="12" x2="6" y2="12"/><line x1="18" y1="12" x2="22" y2="12"/>
                <line x1="4.93" y1="19.07" x2="7.76" y2="16.24"/><line x1="16.24" y1="7.76" x2="19.07" y2="4.93"/>
              </svg>
              Analyzing...
            </span>
          </button>
        </form>
        <p class="form-hint">Paste a full URL including <code>https://</code> for accurate analysis</p>
      </div>
    </div>
  </section>

  <!-- ============================================================
       SAMPLE ANALYSIS — Always visible demo
       ============================================================ -->
  <section class="section demo-section" id="demo-section">
    <div class="container">
      <div class="section-header fade-in">
        <h2>Sample <span class="accent">Analysis</span></h2>
        <p>See how PhishGuard X evaluates a suspicious URL</p>
      </div>
      <div class="demo-card fade-in">
        <div class="results-grid">
          <div class="result-card risk-card">
            <div class="risk-visual">
              <div class="risk-gauge">
                <svg viewBox="0 0 120 120" class="gauge-svg">
                  <circle cx="60" cy="60" r="54" fill="none" stroke="rgba(255,255,255,0.06)" stroke-width="8"/>
                  <circle cx="60" cy="60" r="54" fill="none" stroke="#EF4444" stroke-width="8" stroke-dasharray="339.292" stroke-dashoffset="74.644" stroke-linecap="round" transform="rotate(-90 60 60)"/>
                </svg>
                <div class="risk-value" style="color:#EF4444;">78</div>
              </div>
              <div class="risk-level" style="color:#EF4444;">High Threat</div>
            </div>
            <div class="risk-details">
              <div class="risk-detail-item">
                <span class="detail-label">Threat Level</span>
                <span class="detail-value" style="color:#EF4444;">High</span>
              </div>
              <div class="risk-detail-item">
                <span class="detail-label">Domain Reputation</span>
                <span class="detail-value" style="color:#F97316;">Poor</span>
              </div>
              <div class="risk-detail-item">
                <span class="detail-label">SSL Validity</span>
                <span class="detail-value" style="color:#EF4444;">Not Detected</span>
              </div>
              <div class="risk-detail-item">
                <span class="detail-label">Analysis Time</span>
                <span class="detail-value">Just now</span>
              </div>
            </div>
          </div>
          <div class="result-card findings-card">
            <h3 class="card-title">
              <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                <circle cx="12" cy="12" r="10"/><line x1="12" y1="16" x2="12" y2="12"/><line x1="12" y1="8" x2="12.01" y2="8"/>
              </svg>
              Detection Reasons
            </h3>
            <ul class="findings-list">
              <li class="finding-danger">Uses HTTP instead of HTTPS</li>
              <li class="finding-warning">Suspicious domain keywords</li>
              <li class="finding-warning">Long URL detected</li>
              <li class="finding-info">Domain age unknown</li>
            </ul>
          </div>
          <div class="result-card recommendation-card">
            <h3 class="card-title">
              <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
              </svg>
              Security Recommendation
            </h3>
            <div class="recommendation-body recommendation-danger">
              <p>Avoid visiting this website and verify the domain before entering any personal information.</p>
            </div>
          </div>
        </div>
      </div>
    </div>
  </section>

  <!-- ============================================================
       LIVE RESULTS SECTION (hidden by default)
       ============================================================ -->
  <section class="section results-section" id="results-section" style="display:none;">
    <div class="container">
      <div class="result-header fade-in">
        <h2>Analysis <span class="accent">Results</span></h2>
        <p class="analyzed-url-label">Analyzed: <strong id="analyzed-url-display" class="url-display"></strong></p>
      </div>
      <div class="results-grid">
        <div class="result-card risk-card fade-in">
          <div class="risk-visual">
            <div class="risk-gauge" id="risk-gauge">
              <svg viewBox="0 0 120 120" class="gauge-svg">
                <circle cx="60" cy="60" r="54" fill="none" stroke="rgba(255,255,255,0.06)" stroke-width="8"/>
                <circle cx="60" cy="60" r="54" fill="none" stroke="currentColor" stroke-width="8" stroke-dasharray="339.292" stroke-dashoffset="339.292" stroke-linecap="round" transform="rotate(-90 60 60)" id="gauge-arc"/>
              </svg>
              <div class="risk-value" id="risk-value">0</div>
            </div>
            <div class="risk-level" id="risk-level">Safe</div>
          </div>
          <div class="risk-details">
            <div class="risk-detail-item">
              <span class="detail-label">Threat Level</span>
              <span class="detail-value" id="threat-level">—</span>
            </div>
            <div class="risk-detail-item">
              <span class="detail-label">Domain Reputation</span>
              <span class="detail-value" id="domain-reputation">—</span>
            </div>
            <div class="risk-detail-item">
              <span class="detail-label">SSL Validity</span>
              <span class="detail-value" id="ssl-status">—</span>
            </div>
            <div class="risk-detail-item">
              <span class="detail-label">Analysis Time</span>
              <span class="detail-value" id="analysis-time">—</span>
            </div>
          </div>
        </div>
        <div class="result-card findings-card fade-in">
          <h3 class="card-title">
            <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
              <circle cx="12" cy="12" r="10"/><line x1="12" y1="16" x2="12" y2="12"/><line x1="12" y1="8" x2="12.01" y2="8"/>
            </svg>
            Detection Reasons
          </h3>
          <ul class="findings-list" id="findings-list">
            <li class="finding-placeholder">Submit a URL above to see detection reasons.</li>
          </ul>
        </div>
        <div class="result-card recommendation-card fade-in">
          <h3 class="card-title">
            <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
              <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
            </svg>
            Security Recommendation
          </h3>
          <div class="recommendation-body" id="recommendation-body">
            <p class="recommendation-placeholder">Waiting for analysis...</p>
          </div>
        </div>
      </div>
      <div class="result-actions fade-in">
        <a href="/analyze-url" class="btn btn-secondary">Analyze Another URL</a>
        <a href="/" class="btn btn-primary">Back to Home</a>
      </div>
    </div>
  </section>

  <!-- ============================================================
       FOOTER
       ============================================================ -->
  <footer class="footer" role="contentinfo">
    <div class="container">
      <div class="footer-grid">
        <div class="footer-brand">
          <a href="/" class="nav-logo" aria-label="PhishGuard X Home">
            <svg viewBox="0 0 36 36" fill="none" xmlns="http://www.w3.org/2000/svg" aria-hidden="true" style="width:28px;height:28px;">
              <path d="M18 2L4 9v7c0 6.5 4.5 12.5 14 17 9.5-4.5 14-10.5 14-17V9L18 2z" fill="#00C2FF" opacity="0.9"/>
              <path d="M16 20l-4-4 1.4-1.4L16 17.2l6.6-6.6L24 12l-8 8z" fill="#fff"/>
            </svg>
            <span class="logo-text" style="font-size:1rem;">PhishGuard X</span>
          </a>
          <p>AI-powered phishing detection system protecting organizations from modern cyber threats.</p>
        </div>
        <div class="footer-col">
          <h4>Product</h4>
          <ul>
            <li><a href="/">Features</a></li>
            <li><a href="/">How It Works</a></li>
            <li><a href="/analyze-url">URL Analysis</a></li>
          </ul>
        </div>
        <div class="footer-col">
          <h4>Company</h4>
          <ul>
            <li><a href="#">About</a></li>
            <li><a href="#">Contact</a></li>
          </ul>
        </div>
        <div class="footer-col">
          <h4>Legal</h4>
          <ul>
            <li><a href="#">Privacy Policy</a></li>
            <li><a href="#">Terms of Service</a></li>
          </ul>
        </div>
      </div>
      <div class="footer-bottom">
        <p>&copy; 2025 PhishGuard X. All rights reserved.</p>
        <div class="footer-social">
          <a href="#" aria-label="Twitter / X">X</a>
          <a href="#" aria-label="GitHub">GH</a>
          <a href="#" aria-label="LinkedIn">in</a>
        </div>
      </div>
    </div>
  </footer>

  <script src="{{ url_for('static', filename='script.js') }}"></script>
</body>
</html>
