import { useSyncExternalStore } from "react";

export type Theme = "light" | "dark";
const KEY = "ferret-theme";
const listeners = new Set<() => void>();

export function storedTheme(): Theme | null {
  try {
    const t = localStorage.getItem(KEY);
    return t === "light" || t === "dark" ? t : null;
  } catch {
    return null;
  }
}

/** Applied once from main.tsx before the first render (no inline script under the strict CSP). */
export function applyStoredTheme() {
  const t = storedTheme();
  if (t) document.documentElement.dataset.theme = t;
}

export function effectiveTheme(): Theme {
  const t = document.documentElement.dataset.theme;
  if (t === "light" || t === "dark") return t;
  return window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
}

export function setTheme(t: Theme) {
  document.documentElement.dataset.theme = t;
  try {
    localStorage.setItem(KEY, t);
  } catch {
    /* ignore */
  }
  listeners.forEach((l) => l());
}

export function toggleTheme() {
  setTheme(effectiveTheme() === "dark" ? "light" : "dark");
}

function subscribe(cb: () => void) {
  listeners.add(cb);
  const m = window.matchMedia("(prefers-color-scheme: dark)");
  m.addEventListener("change", cb);
  return () => {
    listeners.delete(cb);
    m.removeEventListener("change", cb);
  };
}

export function useTheme(): Theme {
  return useSyncExternalStore(subscribe, effectiveTheme, () => "light");
}
