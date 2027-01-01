// Runs before first paint so a saved light theme never flashes dark. Key and shape: loadThreeSeedTheme().
try {
  const seed = JSON.parse(localStorage.getItem("opensphere.theme.seeds.v5") || "null");
  if (seed && seed.accent && seed.contrast && seed.surface === "daylight") {
    document.documentElement.setAttribute("data-theme", "light");
    document.documentElement.style.colorScheme = "light";
  }
} catch {
  // Storage blocked or unreadable: keep the default dark theme.
}
