import { useEffect, useRef, useState, useSyncExternalStore } from "react";

const RM = "(prefers-reduced-motion: reduce)";
function subscribeRM(cb: () => void) {
  const m = window.matchMedia(RM);
  m.addEventListener("change", cb);
  return () => m.removeEventListener("change", cb);
}
export function useReducedMotion(): boolean {
  return useSyncExternalStore(
    subscribeRM,
    () => window.matchMedia(RM).matches,
    () => false,
  );
}
export function reducedMotion(): boolean {
  return typeof window !== "undefined" && window.matchMedia(RM).matches;
}

export function useMedia(q: string): boolean {
  return useSyncExternalStore(
    (cb) => {
      const m = window.matchMedia(q);
      m.addEventListener("change", cb);
      return () => m.removeEventListener("change", cb);
    },
    () => window.matchMedia(q).matches,
    () => false,
  );
}

// One shared 1 s ticker for clocks/countdowns; pauses while the tab is hidden.
let tickListeners = new Set<() => void>();
let tickTimer: number | undefined;
let tickNow = Date.now();
function ensureTicker() {
  if (tickTimer !== undefined || typeof window === "undefined") return;
  const run = () => {
    tickNow = Date.now();
    tickListeners.forEach((l) => l());
  };
  tickTimer = window.setInterval(() => {
    if (document.visibilityState === "visible") run();
  }, 1000);
  document.addEventListener("visibilitychange", () => document.visibilityState === "visible" && run());
}
function subscribeTick(cb: () => void) {
  ensureTicker();
  tickListeners.add(cb);
  return () => {
    tickListeners.delete(cb);
  };
}
/** Current time, updated every second (shared timer). */
export function useNow(): number {
  return useSyncExternalStore(subscribeTick, () => tickNow, () => tickNow);
}
export function _resetTicker() {
  tickListeners = new Set();
}

export function useDebounced<T>(v: T, ms = 250): T {
  const [d, setD] = useState(v);
  useEffect(() => {
    const t = window.setTimeout(() => setD(v), ms);
    return () => clearTimeout(t);
  }, [v, ms]);
  return d;
}

export function usePrevious<T>(v: T): T | undefined {
  const r = useRef<T | undefined>(undefined);
  useEffect(() => {
    r.current = v;
  });
  // eslint-disable-next-line react-hooks/refs
  return r.current;
}

export function useDocumentTitle(title: string | undefined) {
  useEffect(() => {
    if (title) document.title = `${title} · Ferret`;
  }, [title]);
}
