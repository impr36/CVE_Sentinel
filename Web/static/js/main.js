document.addEventListener("DOMContentLoaded", () => {
  const form = document.getElementById("assess-form");
  const assessBtn = document.getElementById("assess-btn");
  const fillBtn = document.getElementById("fill-example-btn");
  const loadingPanel = document.getElementById("loading-panel");
  const loadingHeading = document.getElementById("loading-heading");
  const timerEl = document.getElementById("elapsed-timer");
  const advInput = document.getElementById("advisory_url");
  const repoInput = document.getElementById("repo_url");
  const errorSummary = document.getElementById("error-summary");

  if (errorSummary) {
    errorSummary.focus();
  }

  function extractAdvisoryLabel(url) {
    const m = url.match(/(CVE-\d{4}-\d{4,}|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4})/i);
    return m ? m[1].toUpperCase() : "advisory";
  }

  function extractRepoLabel(url) {
    try {
      const parsed = new URL(url.trim());
      if (parsed.hostname.toLowerCase() === "github.com") {
        const parts = parsed.pathname.split("/").filter(Boolean);
        if (parts.length >= 2) {
          return `${parts[0]}/${parts[1].replace(/\.git$/i, "")}`;
        }
      }
    } catch (_) {
      // Ignore malformed URLs; server handles validation
    }
    return "repository";
  }

  if (fillBtn && advInput && repoInput) {
    fillBtn.addEventListener("click", () => {
      advInput.value = "https://nvd.nist.gov/vuln/detail/CVE-2018-18074";
      repoInput.value = "https://github.com/psf/requests";
      advInput.focus();
    });
  }

  if (form && assessBtn && loadingPanel) {
    form.addEventListener("submit", () => {
      assessBtn.disabled = true;
      assessBtn.textContent = "Analysing...";

      if (loadingHeading && advInput && repoInput) {
        const advLabel = extractAdvisoryLabel(advInput.value);
        const repoLabel = extractRepoLabel(repoInput.value);
        loadingHeading.textContent = `Analysing ${advLabel} against ${repoLabel}\u2026`;
      }

      loadingPanel.hidden = false;

      const start = Date.now();
      window.setInterval(() => {
        if (!timerEl) return;
        const secs = Math.floor((Date.now() - start) / 1000);
        const mm = String(Math.floor(secs / 60)).padStart(2, "0");
        const ss = String(secs % 60).padStart(2, "0");
        timerEl.textContent = `${mm}:${ss}`;
      }, 1000);
    });
  }
});
