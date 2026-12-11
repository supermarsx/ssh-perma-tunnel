/* Match the saved theme from mdBook on the same origin. */
(() => {
  const themes = new Set(["light", "rust", "coal", "navy", "ayu"]);
  let theme = "navy";
  try {
    const saved = localStorage.getItem("mdbook-theme")?.replace(/^"|"$/g, "");
    if (themes.has(saved)) theme = saved;
  } catch {
    // Default navy still works with storage disabled.
  }
  document.documentElement.classList.replace("navy", theme);
})();
