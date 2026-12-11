document.addEventListener("DOMContentLoaded", () => {
  const openBtn = document.getElementById("open-clear-modal-btn");
  const cancelBtn = document.getElementById("cancel-clear-btn");
  const modal = document.getElementById("clear-history-modal");

  if (!openBtn || !modal) return;

  openBtn.addEventListener("click", () => {
    modal.hidden = false;
    if (cancelBtn) cancelBtn.focus();
  });

  if (cancelBtn) {
    cancelBtn.addEventListener("click", () => {
      modal.hidden = true;
      openBtn.focus();
    });
  }

  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && !modal.hidden) {
      modal.hidden = true;
      openBtn.focus();
    }
  });
});
