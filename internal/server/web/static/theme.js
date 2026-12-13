// Applies the theme before the page is drawn: the visitor's saved choice,
// otherwise the operating system's preference. Loaded in the head without
// defer so there is no flash of the wrong theme. Without JavaScript the page
// stays light, the design system's default.
(function () {
  "use strict";
  var theme = null;
  try { theme = localStorage.getItem("idpify-theme"); } catch (_) { /* storage unavailable */ }
  if (theme !== "dark" && theme !== "light") {
    theme = window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
  }
  document.documentElement.setAttribute("data-theme", theme);
})();
