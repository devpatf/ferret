import { createContext, useCallback, useContext, useMemo, useState, type ReactNode } from "react";
import { formatMessage, type Vars } from "./format";

export type Locale = "en" | "de";
export const LOCALES: Locale[] = ["en", "de"];
type Dict = Record<string, string>;
export interface MessageModule {
  en: Dict;
  de: Partial<Dict>;
}

// Every feature keeps its strings next to its code in "*.messages.ts"; they are merged here.
const modules = import.meta.glob<{ default: MessageModule }>("../**/*.messages.ts", { eager: true });

export const catalog: Record<Locale, Dict> = { en: {}, de: {} };
for (const m of Object.values(modules)) {
  Object.assign(catalog.en, m.default.en);
  Object.assign(catalog.de, m.default.de);
}

const STORAGE_KEY = "ferret-lang";

export function detectLocale(): Locale {
  try {
    const s = localStorage.getItem(STORAGE_KEY);
    if (s === "en" || s === "de") return s;
  } catch {
    /* storage unavailable */
  }
  const nav = typeof navigator !== "undefined" ? navigator.language : "en";
  return nav.toLowerCase().startsWith("de") ? "de" : "en";
}

let current: Locale = typeof window !== "undefined" ? detectLocale() : "en";

/** Translate outside React (API errors, toasts from non-component code). */
export function translate(key: string, vars?: Vars, locale: Locale = current): string {
  const msg = catalog[locale][key] ?? catalog.en[key] ?? key;
  return formatMessage(msg, vars, locale);
}

export function currentLocale(): Locale {
  return current;
}

export type TFunc = (key: string, vars?: Vars) => string;

interface Ctx {
  locale: Locale;
  setLocale: (l: Locale) => void;
  t: TFunc;
}
const I18nContext = createContext<Ctx | null>(null);

export function I18nProvider({ children, initial }: { children: ReactNode; initial?: Locale }) {
  const [locale, setLocaleState] = useState<Locale>(initial ?? current);
  const setLocale = useCallback((l: Locale) => {
    current = l;
    document.documentElement.lang = l;
    try {
      localStorage.setItem(STORAGE_KEY, l);
    } catch {
      /* ignore */
    }
    setLocaleState(l);
  }, []);
  const value = useMemo<Ctx>(() => ({ locale, setLocale, t: (k, v) => translate(k, v, locale) }), [locale, setLocale]);
  return <I18nContext.Provider value={value}>{children}</I18nContext.Provider>;
}

export function useI18n(): Ctx {
  const c = useContext(I18nContext);
  if (!c) throw new Error("useI18n outside I18nProvider");
  return c;
}

export function useT(): TFunc {
  return useI18n().t;
}
