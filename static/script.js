/* ============================================================
   PhishGuard X — Enterprise Cybersecurity UI
   Animated counters · Scroll effects · Mobile menu
   ============================================================ */

(function () {
  'use strict';

  /* ----------------------------------------------------------
     1. NAVBAR — Scroll effect
     ---------------------------------------------------------- */
  const navbar = document.querySelector('.navbar');

  function handleNavbarScroll() {
    if (window.scrollY > 50) {
      navbar.classList.add('scrolled');
    } else {
      navbar.classList.remove('scrolled');
    }
  }

  window.addEventListener('scroll', handleNavbarScroll, { passive: true });
  // Set initial state
  handleNavbarScroll();

  /* ----------------------------------------------------------
     2. MOBILE MENU TOGGLE
     ---------------------------------------------------------- */
  const menuToggle = document.querySelector('.menu-toggle');
  const navLinks = document.querySelector('.nav-links');

  if (menuToggle && navLinks) {
    menuToggle.addEventListener('click', function () {
      const isOpen = navLinks.classList.contains('open');
      navLinks.classList.toggle('open');
      menuToggle.classList.toggle('active');
      menuToggle.setAttribute('aria-expanded', String(!isOpen));
    });

    // Close menu when a link is clicked
    navLinks.querySelectorAll('a').forEach(function (link) {
      link.addEventListener('click', function () {
        navLinks.classList.remove('open');
        menuToggle.classList.remove('active');
        menuToggle.setAttribute('aria-expanded', 'false');
      });
    });
  }

  /* ----------------------------------------------------------
     3. SCROLL ANIMATIONS — Fade in elements on scroll
     ---------------------------------------------------------- */
  const fadeElements = document.querySelectorAll('.fade-in, .fade-in-stagger');

  const observerOptions = {
    threshold: 0.15,
    rootMargin: '0px 0px -50px 0px'
  };

  const observer = new IntersectionObserver(function (entries) {
    entries.forEach(function (entry) {
      if (entry.isIntersecting) {
        entry.target.classList.add('visible');
      }
    });
  }, observerOptions);

  fadeElements.forEach(function (el) {
    observer.observe(el);
  });

  /* ----------------------------------------------------------
     4. ANIMATED COUNTERS — Statistics section
     ---------------------------------------------------------- */
  const counters = document.querySelectorAll('.counter');

  if (counters.length > 0) {
    const counterObserver = new IntersectionObserver(function (entries) {
      entries.forEach(function (entry) {
        if (entry.isIntersecting) {
          const counter = entry.target;
          const target = parseFloat(counter.getAttribute('data-target'));
          const isDecimal = target % 1 !== 0;
          const duration = 2000; // ms
          const startTime = performance.now();

          function updateCounter(currentTime) {
            const elapsed = currentTime - startTime;
            const progress = Math.min(elapsed / duration, 1);
            // Ease-out cubic
            const eased = 1 - Math.pow(1 - progress, 3);
            const currentValue = eased * target;

            if (isDecimal) {
              counter.textContent = currentValue.toFixed(1);
            } else {
              counter.textContent = Math.floor(currentValue).toLocaleString();
            }

            if (progress < 1) {
              requestAnimationFrame(updateCounter);
            } else {
              // Ensure final value is exact
              if (isDecimal) {
                counter.textContent = target.toFixed(1);
              } else {
                counter.textContent = target.toLocaleString();
              }
            }
          }

          requestAnimationFrame(updateCounter);
          // Stop observing after starting animation
          counterObserver.unobserve(counter);
        }
      });
    }, { threshold: 0.5 });

    counters.forEach(function (counter) {
      counterObserver.observe(counter);
    });
  }

  /* ----------------------------------------------------------
     5. SMOOTH SCROLL — For anchor links
     ---------------------------------------------------------- */
  document.querySelectorAll('a[href^="#"]').forEach(function (anchor) {
    anchor.addEventListener('click', function (e) {
      const targetId = this.getAttribute('href');
      if (targetId === '#') return;

      const targetElement = document.querySelector(targetId);
      if (targetElement) {
        e.preventDefault();
        const navHeight = navbar ? navbar.offsetHeight : 72;
        const targetPosition = targetElement.getBoundingClientRect().top + window.pageYOffset - navHeight;

        window.scrollTo({
          top: targetPosition,
          behavior: 'smooth'
        });
      }
    });
  });

  /* ----------------------------------------------------------
     6. KEYBOARD ACCESSIBILITY — Close menu on Escape
     ---------------------------------------------------------- */
  document.addEventListener('keydown', function (e) {
    if (e.key === 'Escape' && navLinks && navLinks.classList.contains('open')) {
      navLinks.classList.remove('open');
      menuToggle.classList.remove('active');
      menuToggle.setAttribute('aria-expanded', 'false');
      menuToggle.focus();
    }
  });

  /* ----------------------------------------------------------
     7. URL ANALYSIS — Form submission & backend integration
     ---------------------------------------------------------- */
  const urlForm = document.getElementById('url-form');
  const urlInput = document.getElementById('url-input');
  const analyzeBtn = document.getElementById('analyze-btn');
  const resultsSection = document.getElementById('results-section');
  const analyzedUrlDisplay = document.getElementById('analyzed-url-display');
  const riskValue = document.getElementById('risk-value');
  const riskLevel = document.getElementById('risk-level');
  const gaugeArc = document.getElementById('gauge-arc');
  const threatLevel = document.getElementById('threat-level');
  const domainReputation = document.getElementById('domain-reputation');
  const sslStatus = document.getElementById('ssl-status');
  const analysisTime = document.getElementById('analysis-time');
  const findingsList = document.getElementById('findings-list');
  const recommendationBody = document.getElementById('recommendation-body');
  const analyzeFormCard = document.getElementById("analyze-form-card");

  if (urlForm) {
    urlForm.addEventListener('submit', function (e) {
      e.preventDefault();

      const url = urlInput.value.trim();
      if (!url) return;

      // Show loading state
      analyzeBtn.classList.add('loading');
      analyzeBtn.disabled = true;
      resultsSection.style.display = 'none';

      // Hide any previous error
      var existingError = document.querySelector('.analyze-error');
      if (existingError) existingError.remove();

      // Send URL to backend
      fetch('/analyze-url', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: url })
      })
      .then(function (response) {
        return response.json().then(function (data) {
          if (!response.ok) {
            throw new Error(data.error || 'Analysis failed. Please try again.');
          }
          return data;
        });
      })
      .then(function (result) {
        // Map backend field names to what displayResults expects
        var displayResult = {
          score: result.score,
          threatText: result.threat_text,
          threatClass: result.threat_class,
          reputation: result.domain_rep,
          ssl: result.ssl_validity,
          findings: result.findings || [],
          recommendation: result.recommendation
        };

        displayResults(url, displayResult);

        resultsSection.style.display = 'block';
        setTimeout(function () {
          resultsSection.scrollIntoView({ behavior: 'smooth', block: 'start' });
        }, 100);
      })
      .catch(function (err) {
        // Show error in the form card
        var errorDiv = document.createElement('div');
        errorDiv.className = 'analyze-error';
        errorDiv.textContent = err.message || 'An unexpected error occurred. Please try again.';
        if (analyzeFormCard) {
          analyzeFormCard.appendChild(errorDiv);
        }
      })
      .finally(function () {
        analyzeBtn.classList.remove('loading');
        analyzeBtn.disabled = false;
      });
    });
  }

  /**
   * Display analysis results in the UI
   */
  function displayResults(url, result) {
    // Guard: skip if resultsSection is not in DOM
    if (!resultsSection) return;

    // Display analyzed URL
    if (analyzedUrlDisplay) analyzedUrlDisplay.textContent = url;

    // Update risk gauge
    if (riskValue) riskValue.textContent = result.score;
    if (riskLevel) {
      riskLevel.textContent = result.threatText + ' Threat';
      riskLevel.className = 'risk-level risk-' + result.threatClass;
    }

    // Calculate gauge arc offset (circumference = 2 * pi * 54 ≈ 339.292)
    if (gaugeArc) {
      var circumference = 339.292;
      var offset = circumference - (result.score / 100) * circumference;
      gaugeArc.style.strokeDashoffset = offset;
      // SVG elements require setAttribute('class', ...) not .className
      gaugeArc.setAttribute('class', 'risk-' + result.threatClass + '-bg');
    }

    // Update details
    if (threatLevel) {
      threatLevel.textContent = result.threatText;
      threatLevel.className = 'risk-' + result.threatClass;
    }
    if (domainReputation) domainReputation.textContent = result.reputation;
    if (sslStatus) sslStatus.textContent = result.ssl;
    if (analysisTime) analysisTime.textContent = new Date().toLocaleTimeString();

    // Update findings
    if (findingsList) {
      findingsList.innerHTML = '';
      if (!result.findings || result.findings.length === 0) {
        var li = document.createElement('li');
        li.className = 'finding-placeholder';
        li.textContent = 'No findings to display.';
        findingsList.appendChild(li);
      } else {
        result.findings.forEach(function (finding) {
          var li = document.createElement('li');
          li.className = 'finding-' + finding.type;
          li.textContent = finding.text;
          findingsList.appendChild(li);
        });
      }
    }

    // Update recommendation
    if (recommendationBody) {
      var recClass = 'recommendation-' + result.threatClass;
      recommendationBody.className = 'recommendation-body ' + recClass;
      recommendationBody.innerHTML = '<p>' + result.recommendation + '</p>';
    }

    // Trigger fade-in animations
    if (resultsSection) {
      var fadeElements = resultsSection.querySelectorAll('.fade-in');
      fadeElements.forEach(function (el) {
        el.classList.remove('visible');
        // Force reflow
        void el.offsetWidth;
        el.classList.add('visible');
      });
    }
  }

})();
