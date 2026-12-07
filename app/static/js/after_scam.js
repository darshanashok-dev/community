/**
 * Client-side session progress tracker for the After-Scam Recovery steps.
 * Purely in-memory in the current browser tab; nothing is stored or transmitted.
 */
(function () {
  "use strict";

  const checkboxes = document.querySelectorAll(".recovery-step-check");
  const statusEl = document.getElementById("recovery-progress-text");
  const resetBtn = document.getElementById("reset-recovery-checks");
  const progressFill = document.getElementById("recovery-progress-fill");

  if (!checkboxes.length || !statusEl) {
    return;
  }

  function updateProgress() {
    let completed = 0;
    checkboxes.forEach(function (box) {
      const card = box.closest(".step-card");
      if (box.checked) {
        completed += 1;
      }
      if (card) {
        card.classList.toggle("step-card--done", box.checked);
      }
    });
    statusEl.textContent =
      completed + " of " + checkboxes.length + " recovery steps marked complete (for your reference only).";
    if (progressFill) {
      const pct = Math.round((completed / checkboxes.length) * 100);
      progressFill.style.width = pct + "%";
    }
  }

  checkboxes.forEach(function (box) {
    box.addEventListener("change", updateProgress);
  });

  if (resetBtn) {
    resetBtn.addEventListener("click", function () {
      checkboxes.forEach(function (box) {
        box.checked = false;
      });
      updateProgress();
    });
  }

  updateProgress();
})();
