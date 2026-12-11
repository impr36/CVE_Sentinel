document.addEventListener("DOMContentLoaded", () => {
  const countdownEl = document.getElementById("rate-limit-countdown");
  const localEl = document.getElementById("rate-limit-local-time");
  if (!countdownEl) return;

  const epochAttr = countdownEl.getAttribute("data-reset-epoch");
  const resetEpoch = epochAttr ? parseInt(epochAttr, 10) : NaN;
  if (!Number.isFinite(resetEpoch) || resetEpoch <= 0) return;

  if (localEl) {
    const dt = new Date(resetEpoch * 1000);
    localEl.textContent = dt.toLocaleString();
  }

  function updateTimer() {
    const nowSec = Math.floor(Date.now() / 1000);
    const diff = Math.max(0, resetEpoch - nowSec);
    if (diff === 0) {
      countdownEl.textContent = "00:00 (ready to retry)";
      return;
    }
    const mins = Math.floor(diff / 60);
    const secs = diff % 60;
    countdownEl.textContent = `${String(mins).padStart(2, "0")}:${String(secs).padStart(2, "0")}`;
  }

  updateTimer();
  window.setInterval(updateTimer, 1000);
});
