import { useSyncExternalStore } from "react";
import { enUS } from "./en-US";

export type Locale = "zh-CN" | "en-US";
export type LocalePreference = Locale | "system";

const STORAGE_KEY = "dnsblackhole.locale";
const SUPPORTED: Locale[] = ["zh-CN", "en-US"];

const DICTIONARIES: Record<Locale, Record<string, string>> = {
  "zh-CN": {},
  "en-US": enUS,
};

const listeners = new Set<() => void>();

function detectSystemLocale(): Locale {
  if (typeof navigator === "undefined") {
    return "zh-CN";
  }
  const languages = navigator.languages?.length ? navigator.languages : [navigator.language];
  for (const tag of languages) {
    const lower = (tag || "").toLowerCase();
    if (lower.startsWith("zh")) {
      return "zh-CN";
    }
    if (lower.startsWith("en")) {
      return "en-US";
    }
  }
  return "en-US";
}

function readStoredPreference(): LocalePreference {
  if (typeof window === "undefined") {
    return "system";
  }
  try {
    const stored = window.localStorage.getItem(STORAGE_KEY);
    if (stored === "system" || (SUPPORTED as string[]).includes(stored ?? "")) {
      return stored as LocalePreference;
    }
  } catch (error) {
    console.warn("读取语言偏好失败，改为跟随系统", error);
  }
  return "system";
}

let preference: LocalePreference = readStoredPreference();
let active: Locale = preference === "system" ? detectSystemLocale() : preference;

function syncDocumentLang(): void {
  if (typeof document !== "undefined") {
    document.documentElement.lang = active;
  }
}

syncDocumentLang();

function emitLocaleChange(): void {
  for (const listener of listeners) {
    listener();
  }
}

export function subscribeLocale(listener: () => void): () => void {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

export function getLocalePreference(): LocalePreference {
  return preference;
}

export function getLocale(): Locale {
  return active;
}

export function getIntlLocale(): string {
  return active;
}

/**
 * 翻译文案，`params` 用 `{name}` 占位符替换。
 * 字典以中文原文为键（gettext 风格），未命中时回退原文，避免出现空白或裸 key。
 */
export function t(text: string, params?: Record<string, string | number>): string {
  const dictionary = DICTIONARIES[active];
  let result = dictionary[text] ?? text;
  if (params) {
    for (const [key, value] of Object.entries(params)) {
      result = result.split(`{${key}}`).join(String(value));
    }
  }
  return result;
}

/**
 * 零刷新即时切换界面语言。
 * React 组件通过 useI18n() 自动重渲染，保留当前页面状态与未保存配置草稿。
 */
export function setLocalePreference(next: LocalePreference, onChanged?: (locale: Locale) => void): void {
  const nextActive = next === "system" ? detectSystemLocale() : next;
  const changed = nextActive !== active || next !== preference;
  preference = next;
  active = nextActive;
  if (typeof window !== "undefined") {
    try {
      window.localStorage.setItem(STORAGE_KEY, next);
    } catch (error) {
      console.warn("保存语言偏好失败", error);
    }
  }
  syncDocumentLang();
  if (changed) {
    onChanged?.(active);
    emitLocaleChange();
  }
}

export function localeLabel(locale: Locale): string {
  return locale === "zh-CN" ? "简体中文" : "English";
}

export function useI18n(): {
  locale: Locale;
  preference: LocalePreference;
  t: typeof t;
  setLocalePreference: typeof setLocalePreference;
} {
  const currentLocale = useSyncExternalStore(subscribeLocale, getLocale, getLocale);
  const currentPreference = useSyncExternalStore(
    subscribeLocale,
    getLocalePreference,
    getLocalePreference,
  );
  return {
    locale: currentLocale,
    preference: currentPreference,
    t,
    setLocalePreference,
  };
}
