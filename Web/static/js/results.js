document.addEventListener("DOMContentLoaded", () => {
  const printBtn = document.getElementById("print-pdf-btn");
  const copyBtn = document.getElementById("copy-summary-btn");
  const copyStatus = document.getElementById("copy-status");
  const summarySource = document.getElementById("verdict-summary-text");

  if (printBtn) {
    printBtn.addEventListener("click", () => {
      window.print();
    });
  }

  if (copyBtn && summarySource) {
    copyBtn.addEventListener("click", async () => {
      const text = summarySource.textContent ? summarySource.textContent.trim() : "";
      if (!text) return;
      try {
        await navigator.clipboard.writeText(text);
        if (copyStatus) {
          copyStatus.textContent = "Copied!";
          window.setTimeout(() => {
            copyStatus.textContent = "";
          }, 2500);
        }
      } catch (_) {
        if (copyStatus) {
          copyStatus.textContent = "Copy failed";
        }
      }
    });
  }

  const expandedForPrint = [];
  window.addEventListener("beforeprint", () => {
    document.querySelectorAll("details").forEach((el) => {
      if (!el.open) {
        el.open = true;
        expandedForPrint.push(el);
      }
    });
  });

  window.addEventListener("afterprint", () => {
    while (expandedForPrint.length > 0) {
      const el = expandedForPrint.pop();
      if (el) el.open = false;
    }
  });
});
