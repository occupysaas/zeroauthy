import { defineStore } from 'pinia'
import { activeI18n, rememberLocale, savedLocale, switchLocale, type Locale } from '../i18n'
import { saveCollapsedGroups, savedCollapsedGroups, savedSidebarCollapsed, saveSidebarCollapsed } from '../layout/sidebarState'
import { applyTheme, savedTheme, type Theme } from '../theme'

// Per-browser conveniences: the colour theme, the display language and the
// sidebar's layout.
export const usePreferencesStore = defineStore('preferences', {
  state: () => ({
    theme: savedTheme() as Theme,
    locale: savedLocale() as Locale,
    sidebarCollapsed: savedSidebarCollapsed(),
    collapsedGroups: savedCollapsedGroups(),
  }),
  actions: {
    setSidebarCollapsed(v: boolean): void {
      this.sidebarCollapsed = v
      saveSidebarCollapsed(v)
    },

    // toggleGroup collapses or expands one sidebar group, leaving the others.
    toggleGroup(group: string): void {
      this.collapsedGroups = this.collapsedGroups.includes(group) ? this.collapsedGroups.filter((g) => g !== group) : [...this.collapsedGroups, group]
      saveCollapsedGroups(this.collapsedGroups)
    },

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
