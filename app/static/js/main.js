/**
 * Progressive-enhancement navigation toggle for responsive layouts.
 */
(function () {
  "use strict";

  const toggleButton = document.getElementById("nav-toggle");
  const navMenu = document.getElementById("primary-navigation");
  const header = document.querySelector(".site-header");

  if (!toggleButton || !navMenu) {
    return;
  }

  function setMenuOpen(isOpen) {
    toggleButton.setAttribute("aria-expanded", String(isOpen));
    navMenu.classList.toggle("is-open", isOpen);
  }

  toggleButton.addEventListener("click", function () {
    const currentlyOpen = toggleButton.getAttribute("aria-expanded") === "true";
    setMenuOpen(!currentlyOpen);
  });

  navMenu.querySelectorAll("a").forEach(function (link) {
    link.addEventListener("click", function () {
      if (navMenu.classList.contains("is-open")) {
        setMenuOpen(false);
      }
    });
  });

  document.addEventListener("click", function (event) {
    if (
      navMenu.classList.contains("is-open") &&
      header &&
      !header.contains(event.target)
    ) {
      setMenuOpen(false);
    }
  });

  document.addEventListener("keydown", function (event) {
    if (event.key === "Escape" && navMenu.classList.contains("is-open")) {
      setMenuOpen(false);
      toggleButton.focus();
    }
  });
})();
