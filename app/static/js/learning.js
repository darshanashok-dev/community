/**
 * Progressive-enhancement helper for the Learning & Quiz page.
 * Sets the quiz score bar width cleanly without inline styles and tracks live answer count.
 */
(function () {
  "use strict";

  const meterFill = document.querySelector(".score-meter__fill[data-score]");
  if (meterFill) {
    const score = Number(meterFill.getAttribute("data-score")) || 0;
    const clamped = Math.max(0, Math.min(100, score));
    meterFill.style.width = clamped + "%";
  }

  const quizForm = document.getElementById("learning-quiz-form");
  const progressText = document.getElementById("quiz-progress-text");
  const progressFill = document.getElementById("quiz-progress-fill");

  if (!quizForm || !progressText) {
    return;
  }

  const questionGroups = quizForm.querySelectorAll(".quiz-question");
  const totalQuestions = questionGroups.length;

  function updateQuizProgress() {
    let answered = 0;
    questionGroups.forEach(function (group) {
      const checked = group.querySelector('input[type="radio"]:checked');
      if (checked) {
        answered += 1;
      }
      group.classList.toggle("quiz-question--answered", Boolean(checked));
    });

    progressText.textContent =
      answered + " of " + totalQuestions + " questions selected.";

    if (progressFill && totalQuestions > 0) {
      const pct = Math.round((answered / totalQuestions) * 100);
      progressFill.style.width = pct + "%";
    }
  }

  quizForm.addEventListener("change", updateQuizProgress);
  updateQuizProgress();
})();
