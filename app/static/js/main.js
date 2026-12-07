/**
 * Progressive-enhancement navigation, accessible dropdown popovers (Resources &
 * Explore Tools), click-outside handling, and full keyboard Escape / arrow navigation.
 */
(function () {
  "use strict";

  const header = document.querySelector(".site-header");
  const toggleButton = document.getElementById("nav-toggle");
  const navMenu = document.getElementById("primary-navigation");

  const dropdownPairs = [
    {
      trigger: document.getElementById("resources-toggle"),
      menu: document.getElementById("resources-menu")
    },
    {
      trigger: document.getElementById("explore-tools-toggle"),
      menu: document.getElementById("explore-tools-menu")
    }
  ].filter(function (pair) {
    return pair.trigger && pair.menu;
  });

  function setDropdownOpen(pair, isOpen) {
    pair.trigger.setAttribute("aria-expanded", String(isOpen));
    pair.menu.hidden = !isOpen;
    pair.trigger.classList.toggle("is-open", isOpen);
  }

  function closeAllDropdowns(exceptPair) {
    dropdownPairs.forEach(function (pair) {
      if (pair !== exceptPair) {
        setDropdownOpen(pair, false);
      }
    });
  }

  function setMenuOpen(isOpen) {
    if (!toggleButton || !navMenu) {
      return;
    }
    toggleButton.setAttribute("aria-expanded", String(isOpen));
    navMenu.classList.toggle("is-open", isOpen);
  }

  if (toggleButton && navMenu) {
    toggleButton.addEventListener("click", function () {
      const nextOpen = toggleButton.getAttribute("aria-expanded") !== "true";
      closeAllDropdowns(null);
      setMenuOpen(nextOpen);
    });

    navMenu.querySelectorAll("a").forEach(function (link) {
      link.addEventListener("click", function () {
        if (navMenu.classList.contains("is-open")) {
          setMenuOpen(false);
        }
        closeAllDropdowns(null);
      });
    });
  }

  dropdownPairs.forEach(function (pair) {
    pair.trigger.addEventListener("click", function (event) {
      event.stopPropagation();
      const willOpen = pair.trigger.getAttribute("aria-expanded") !== "true";
      closeAllDropdowns(pair);
      setDropdownOpen(pair, willOpen);
    });

    pair.trigger.addEventListener("keydown", function (event) {
      if (event.key === "ArrowDown") {
        event.preventDefault();
        closeAllDropdowns(pair);
        setDropdownOpen(pair, true);
        const firstLink = pair.menu.querySelector("a");
        if (firstLink) {
          firstLink.focus();
        }
      } else if (event.key === "Escape") {
        setDropdownOpen(pair, false);
        pair.trigger.focus();
      }
    });

    const items = Array.prototype.slice.call(pair.menu.querySelectorAll("a"));
    items.forEach(function (item, idx) {
      item.addEventListener("keydown", function (event) {
        if (event.key === "ArrowDown") {
          event.preventDefault();
          items[(idx + 1) % items.length].focus();
        } else if (event.key === "ArrowUp") {
          event.preventDefault();
          items[(idx - 1 + items.length) % items.length].focus();
        } else if (event.key === "Home") {
          event.preventDefault();
          items[0].focus();
        } else if (event.key === "End") {
          event.preventDefault();
          items[items.length - 1].focus();
        } else if (event.key === "Escape") {
          event.preventDefault();
          setDropdownOpen(pair, false);
          pair.trigger.focus();
        }
      });

      item.addEventListener("click", function () {
        setDropdownOpen(pair, false);
        setMenuOpen(false);
      });
    });
  });

  document.addEventListener("click", function (event) {
    dropdownPairs.forEach(function (pair) {
      const container = pair.trigger.parentElement;
      if (
        pair.trigger.getAttribute("aria-expanded") === "true" &&
        container &&
        !container.contains(event.target)
      ) {
        setDropdownOpen(pair, false);
      }
    });

    if (
      navMenu &&
      navMenu.classList.contains("is-open") &&
      header &&
      !header.contains(event.target)
    ) {
      setMenuOpen(false);
    }
  });

  document.addEventListener("keydown", function (event) {
    if (event.key === "Escape") {
      let handled = false;
      dropdownPairs.forEach(function (pair) {
        if (pair.trigger.getAttribute("aria-expanded") === "true") {
          setDropdownOpen(pair, false);
          pair.trigger.focus();
          handled = true;
        }
      });
      if (!handled && navMenu && navMenu.classList.contains("is-open")) {
        setMenuOpen(false);
        if (toggleButton) {
          toggleButton.focus();
        }
      }
    }
  });
})();
