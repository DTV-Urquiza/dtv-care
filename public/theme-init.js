try {
  var saved = localStorage.getItem("dtv-care-theme");
  var prefersDark =
    typeof window.matchMedia === "function" &&
    window.matchMedia("(prefers-color-scheme: dark)").matches;
  if (saved === "dark" || (saved === "system" && prefersDark)) {
    document.documentElement.classList.add("dark");
  } else {
    document.documentElement.classList.remove("dark");
  }
} catch (_e) {
  // Sin acceso a localStorage
}
