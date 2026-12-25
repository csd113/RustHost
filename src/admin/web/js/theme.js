// Runs before the first paint, so that the page does not flash.
"use strict";
(() => {
  let chosen = null;
  try {
    chosen = localStorage.getItem("rusthost-theme");
  } catch {
    // Storage can be turned off. The system's preference is used then.
  }
  if (chosen === "light" || chosen === "dark") {
    document.documentElement.dataset.theme = chosen;
  }
})();
