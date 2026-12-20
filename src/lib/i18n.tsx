import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from "react";

import { api } from "./ipc";
import { EN_CATALOG } from "./i18n/catalog";

export type Lang = "es" | "en";
export type TranslationVars = Record<string, string | number>;

export const LANG_STORAGE_KEY = "blackbox.language";

export function isLang(value: unknown): value is Lang {
  return value === "es" || value === "en";
}

/** First launch: Spanish for Spanish systems, English for everything else. */
export function detectLanguage(navigatorLanguage?: string | null): Lang {
  const raw = (
    navigatorLanguage ?? (typeof navigator !== "undefined" ? navigator.language : "")
  ).toLowerCase();
  if (!raw) return "es";
  return raw.startsWith("es") ? "es" : "en";
}

function readStoredLanguage(): Lang | null {
  try {
    const stored = window.localStorage.getItem(LANG_STORAGE_KEY);
    return isLang(stored) ? stored : null;
  } catch {
    return null;
  }
}

/** Replaces `{name}` placeholders; unknown placeholders stay untouched. */
export function interpolate(template: string, vars?: TranslationVars): string {
  if (!vars) return template;
  return template.replace(/\{(\w+)\}/g, (match, key: string) => {
    const value = vars[key];
    return value == null ? match : String(value);
  });
}

/**
 * Spanish source copy is the canonical key. English looks the key up in the
 * merged dictionary and falls back to the Spanish text when missing.
 */
export function translate(lang: Lang, text: string, vars?: TranslationVars): string {
  const template = lang === "en" ? (EN_CATALOG[text] ?? text) : text;
  return interpolate(template, vars);
}

interface I18nContextValue {
  lang: Lang;
  setLang: (lang: Lang) => void;
  t: (text: string, vars?: TranslationVars) => string;
}

const I18nContext = createContext<I18nContextValue | null>(null);

export function I18nProvider({ children }: { children: ReactNode }) {
  const [lang, setLangState] = useState<Lang>(() => readStoredLanguage() ?? detectLanguage());

  const setLang = useCallback((next: Lang) => {
    setLangState(next);
    try {
      window.localStorage.setItem(LANG_STORAGE_KEY, next);
    } catch {
      // Language still applies for this session when storage is unavailable.
    }
  }, []);

  useEffect(() => {
    document.documentElement.lang = lang;
    // Best-effort: keep the native tray labels in the selected language.
    void api.setTrayLanguage(lang).catch(() => {});
  }, [lang]);

  const value = useMemo<I18nContextValue>(
    () => ({
      lang,
      setLang,
      t: (text, vars) => translate(lang, text, vars),
    }),
    [lang, setLang],
  );

  return <I18nContext.Provider value={value}>{children}</I18nContext.Provider>;
}

export function useI18n(): I18nContextValue {
  const context = useContext(I18nContext);
  if (!context) throw new Error("useI18n must be used inside I18nProvider");
  return context;
}
