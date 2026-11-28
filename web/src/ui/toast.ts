// Global toast bus so that non-React code (API handlers) can show feedback.
export interface ToastMsg {
  id: number;
  text: string;
  icon?: string;
  tone?: "default" | "err" | "warn";
  ms?: number;
}
type Listener = (t: ToastMsg) => void;
const listeners = new Set<Listener>();
let n = 0;

export function toast(text: string, opts: Omit<ToastMsg, "id" | "text"> = {}) {
  const t: ToastMsg = { id: ++n, text, icon: "check", ...opts };
  listeners.forEach((l) => l(t));
}
export function subscribeToasts(l: Listener) {
  listeners.add(l);
  return () => {
    listeners.delete(l);
  };
}
