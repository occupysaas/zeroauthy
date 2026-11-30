import { createI18n, type I18n } from 'vue-i18n'
import en from './locales/en'

// The languages the console is translated into, each by its own name. A
// locale marked beta has not been reviewed by a fluent speaker yet (LR46-3);
// the language menu says so. Add a language: copy locales/en.ts to
// locales/<code>.ts, translate it and list it here (docs/i18n.md).
export const locales: readonly { code: string; name: string; beta?: boolean }[] = [
  { code: 'en', name: 'English' },
  { code: 'fr', name: 'Français', beta: true },
  { code: 'de', name: 'Deutsch', beta: true },
  { code: 'es', name: 'Español', beta: true },
  { code: 'it', name: 'Italiano', beta: true },
  { code: 'pt', name: 'Português', beta: true },
  { code: 'nl', name: 'Nederlands', beta: true },
  { code: 'pl', name: 'Polski', beta: true },
  { code: 'sv', name: 'Svenska', beta: true },
  { code: 'ja', name: '日本語', beta: true },
  { code: 'zh', name: '简体中文', beta: true },
  { code: 'ko', name: '한국어', beta: true },
  { code: 'tr', name: 'Türkçe', beta: true },
  { code: 'uk', name: 'Українська', beta: true },
  { code: 'cs', name: 'Čeština', beta: true },
  { code: 'da', name: 'Dansk', beta: true },
  { code: 'fi', name: 'Suomi', beta: true },
  { code: 'nb', name: 'Norsk bokmål', beta: true },
  { code: 'ro', name: 'Română', beta: true },
  { code: 'hu', name: 'Magyar', beta: true },
  { code: 'id', name: 'Bahasa Indonesia', beta: true },
  { code: 'vi', name: 'Tiếng Việt', beta: true },
  { code: 'el', name: 'Ελληνικά', beta: true },
  { code: 'bg', name: 'Български', beta: true },
  { code: 'hr', name: 'Hrvatski', beta: true },
  { code: 'sk', name: 'Slovenčina', beta: true },
  { code: 'sl', name: 'Slovenščina', beta: true },
  { code: 'ca', name: 'Català', beta: true },
  { code: 'th', name: 'ไทย', beta: true },
  { code: 'hi', name: 'हिन्दी', beta: true },
]

export type Locale = string

// Catalogs other than English load on demand, one chunk per language, so
// shipping more languages does not grow the console's main bundle.
const loaders = import.meta.glob<{ default: Record<string, unknown> }>(['./locales/*.ts', '!./locales/*.test.ts', '!./locales/en.ts'])

// The Composition API flavour of vue-i18n's instance, which the console uses.
export type ConsoleI18n = I18n<Record<string, never>, Record<string, never>, Record<string, never>, string, false>

const KEY = 'zeroauthy.console.locale'

function supported(code: string | null | undefined): Locale | null {
  const primary = (code ?? '').toLowerCase().split('-')[0]
  return locales.find((l) => l.code === primary)?.code ?? null
}

// The newest instance, which the preferences store switches when the
// operator picks a language.
let current: ConsoleI18n | null = null

// activeI18n is the instance createConsoleI18n made last, if any.
export function activeI18n(): ConsoleI18n | null {
  return current
}

// createConsoleI18n makes the vue-i18n instance, starting in locale.
export function createConsoleI18n(locale: Locale): ConsoleI18n {
  const quiet = import.meta.env.PROD
  current = createI18n({
    legacy: false,
    locale,
    fallbackLocale: 'en',
    missingWarn: !quiet,
    fallbackWarn: !quiet,
    messages: { en },
  })
  return current
}

// savedLocale is the operator's saved choice, else the browser's first
// supported language, else English. Storage may be unavailable.
export function savedLocale(): Locale {
  try {
    const v = supported(window.localStorage.getItem(KEY))
    if (v) return v
  } catch {
    // Fall through to the browser's languages.
  }
  for (const l of navigator.languages ?? []) {
    const v = supported(l)
    if (v) return v
  }
  return 'en'
}

// loadLocale makes sure l's messages are in the instance. A catalog that
// fails to load leaves the locale on the English fallback.
export async function loadLocale(i18n: ConsoleI18n, l: Locale): Promise<void> {
  if (l === 'en' || i18n.global.availableLocales.includes(l)) return
  const load = loaders[`./locales/${l}.ts`]
  if (!load) return
  try {
    i18n.global.setLocaleMessage(l, (await load()).default as never)
  } catch {
    // Network or chunk failure: English stays.
  }
}

// switchLocale loads l's catalog, then applies it.
export async function switchLocale(i18n: ConsoleI18n, l: Locale): Promise<void> {
  await loadLocale(i18n, l)
  applyLocale(i18n, l)
}

// applyLocale switches the instance to l and marks the page's language. It
// does not remember anything: startup uses it with the detected locale.
export function applyLocale(i18n: ConsoleI18n, l: Locale): void {
  i18n.global.locale.value = l
  document.documentElement.lang = l
}

// rememberLocale saves the operator's explicit choice.
export function rememberLocale(l: Locale): void {
  try {
    window.localStorage.setItem(KEY, l)
  } catch {
    // Storage may be unavailable; the language still applies to this page.
  }
}
