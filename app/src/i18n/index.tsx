import React, { createContext, useContext } from "react";
import en from "./en.json";
import de from "./de.json";

export type Locale = "en" | "de";
type Dict = typeof en;

const DICTS: Record<Locale, Dict> = { en, de };

interface I18nContextValue {
  locale: Locale;
  setLocale: (next: Locale) => void;
  t: (path: string) => string;
}

const I18nContext = createContext<I18nContextValue>({
  locale: "en",
  setLocale: () => {},
  t: (p) => p,
});

export function lookupTranslation(locale: Locale, path: string): string {
  const parts = path.split(".");
  let cur: unknown = DICTS[locale] ?? DICTS.en;
  for (const part of parts) {
    if (cur && typeof cur === "object" && part in (cur as Record<string, unknown>)) {
      cur = (cur as Record<string, unknown>)[part];
    } else {
      return path;
    }
  }
  return typeof cur === "string" ? cur : path;
}

export const I18nProvider: React.FC<{
  locale: Locale;
  onChangeLocale: (next: Locale) => void;
  children: React.ReactNode;
}> = ({ locale, onChangeLocale, children }) => {
  const t = (path: string) => lookupTranslation(locale, path);
  return (
    <I18nContext.Provider value={{ locale, setLocale: onChangeLocale, t }}>
      {children}
    </I18nContext.Provider>
  );
};

export function useI18n(): I18nContextValue {
  return useContext(I18nContext);
}
