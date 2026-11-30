import { defineStore } from 'pinia'
import { activeI18n, rememberLocale, savedLocale, switchLocale, type Locale } from '../i18n'
import { applyTheme, savedTheme, type Theme } from '../theme'

// Per-browser conveniences: the colour theme and the display language.
export const usePreferencesStore = defineStore('preferences', {
  state: () => ({
    theme: savedTheme() as Theme,
    locale: savedLocale() as Locale,
  }),
  actions: {
    setTheme(t: Theme): void {
      this.theme = t
      applyTheme(t)
    },

    // setLocale loads the language's catalog if needed, then applies it.
    async setLocale(l: Locale): Promise<void> {
      this.locale = l
      rememberLocale(l)
      const i18n = activeI18n()
      if (i18n) await switchLocale(i18n, l)
    },
  },
})
