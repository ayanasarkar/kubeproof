// Set the theme before the page paints, so it never flashes. A file, not inline,
// so the site's Content-Security-Policy can forbid every inline script.
try {
  var saved = localStorage.getItem("theme");
} catch (e) {}
if (saved === "dark" || (!saved && matchMedia("(prefers-color-scheme: dark)").matches))
  document.documentElement.classList.add("dark");
