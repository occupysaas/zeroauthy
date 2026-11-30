import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { applyLocale, createConsoleI18n, locales, rememberLocale, savedLocale, switchLocale } from './i18n'

const KEY = 'zeroauthy.console.locale'

function languages(list: string[]) {
  vi.spyOn(navigator, 'languages', 'get').mockReturnValue(list)
}

beforeEach(() => window.localStorage.clear())
afterEach(() => vi.restoreAllMocks())

describe('savedLocale', () => {
  it('prefers the stored choice over the browser', () => {
    window.localStorage.setItem(KEY, 'en')
    languages(['fr-FR'])
    expect(savedLocale()).toBe('en')
  })

  it('matches a browser language by its primary subtag', () => {
    languages(['fr-FR', 'en-GB'])
    expect(savedLocale()).toBe('fr')
  })

  it('takes the first supported browser language', () => {
    languages(['xx-XX', 'de-AT', 'fr-FR'])
    expect(savedLocale()).toBe('de')
  })

  it('falls back to English when nothing matches', () => {
    languages(['xx-XX', 'yy'])
    expect(savedLocale()).toBe('en')
  })

  it('falls back to the browser when storage throws', () => {
    vi.spyOn(Storage.prototype, 'getItem').mockImplementation(() => {
      throw new Error('blocked')
    })
    languages(['en-US'])
    expect(savedLocale()).toBe('en')
  })
})

describe('startup and remembering', () => {
  it('applyLocale sets the language without saving it', () => {
    const i18n = createConsoleI18n('en')
    applyLocale(i18n, 'en')
    expect(document.documentElement.lang).toBe('en')
    expect(window.localStorage.getItem(KEY)).toBeNull()
  })

  it('rememberLocale saves, and tolerates unavailable storage', () => {
    rememberLocale('en')
    expect(window.localStorage.getItem(KEY)).toBe('en')
    vi.spyOn(Storage.prototype, 'setItem').mockImplementation(() => {
      throw new Error('blocked')
    })
    expect(() => rememberLocale('en')).not.toThrow()
  })
})

describe('loading catalogs', () => {
  it('leaves an unknown locale on the English fallback', async () => {
    const i18n = createConsoleI18n('en')
    await switchLocale(i18n, 'xx')
    expect(i18n.global.t('language')).toBe('Language')
  })

  it.each(locales.filter((l) => l.code !== 'en').map((l) => l.code))('loads %s on demand and translates with it', async (code) => {
    const i18n = createConsoleI18n('en')
    expect(i18n.global.availableLocales).not.toContain(code)
    await switchLocale(i18n, code)
    expect(i18n.global.availableLocales).toContain(code)
    expect(document.documentElement.lang).toBe(code)
    expect(i18n.global.t('nav.users')).not.toBe('')
  })
})

// Translated fragments are never glued together: word order differs between
// languages, so a sentence is one message with placeholders.
describe('no concatenated translations', () => {
  const sources = import.meta.glob<string>(['./**/*.vue', './**/*.ts', '!./**/*.test.ts', '!./locales/**'], { eager: true, query: '?raw', import: 'default' })
  it.each(Object.keys(sources))('%s', (file) => {
    const glued = /\bt\([^()]*\)\s*\+\s*['"`]|['"`]\s*\+\s*t\(/
    expect(sources[file].split('\n').filter((line) => glued.test(line))).toEqual([])
  })
})
