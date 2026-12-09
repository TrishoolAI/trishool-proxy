// Appearance: "system" | "light" | "dark". The design system's light mode is opt-in on <html data-theme>;
// "system" is resolved here and follows the OS live.

const mq = window.matchMedia("(prefers-color-scheme: light)");
let mode = localStorage.getItem("appearance") ?? "system";

function paint() {
  const light = mode === "light" || (mode === "system" && mq.matches);
  document.documentElement.dataset.theme = light ? "light" : "dark";
}

mq.addEventListener("change", paint);

export function applyAppearance(next: string) {
  // ?theme=light|dark previews a theme in the browser without touching settings.
  const forced = new URLSearchParams(location.search).get("theme");
  mode = forced ?? next ?? "system";
  localStorage.setItem("appearance", next ?? "system");
  paint();
}

paint();
