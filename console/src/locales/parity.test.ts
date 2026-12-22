import { describe, expect, it } from 'vitest'
import { locales } from '../i18n'
import en from './en'
import terminology from './terminology.json'

function leaves(node: unknown, prefix = '', out: Record<string, string> = {}): Record<string, string> {
  if (typeof node === 'string') out[prefix] = node
  else if (node && typeof node === 'object') {
    for (const [k, v] of Object.entries(node)) leaves(v, prefix ? prefix + '.' + k : k, out)
  }
  return out
}
const placeholders = (text: string) => [...text.matchAll(/\{\s*([A-Za-z_][\w]*)\s*\}/g)].map((m) => m[1]).sort()

function keys(node: unknown, prefix = '', out: string[] = []): string[] {
  if (typeof node === 'string') out.push(prefix)
  else if (node && typeof node === 'object') {
    for (const [k, v] of Object.entries(node)) keys(v, prefix ? prefix + '.' + k : k, out)
  }
  return out.sort()
}

// Every catalog file in this directory (tests excluded), found by glob so a
// second language is checked without editing this test.
const catalogs = import.meta.glob<{ default: unknown }>(['./*.ts', '!./*.test.ts'], { eager: true })

describe('locale catalogs', () => {
  it('finds the English catalog', () => {
    expect(Object.keys(catalogs)).toContain('./en.ts')
  })

  it('has a catalog for every listed locale and none unlisted', () => {
    expect(Object.keys(catalogs).map((f) => f.slice(2, -3)).sort()).toEqual(locales.map((l) => l.code).sort())
  })

  it.each(locales.filter((l) => l.code !== 'en').map((l) => l.code))('%s has exactly the English keys', (code) => {
    expect(keys(catalogs[`./${code}.ts`].default)).toEqual(keys(en))
  })

  it.each(locales.filter((l) => l.code !== 'en').map((l) => l.code))('%s keeps every placeholder of each English message', (code) => {
    const theirs = leaves(catalogs[`./${code}.ts`].default), ours = leaves(en)
    const wrong = Object.keys(ours).filter((k) => placeholders(ours[k]).join() !== placeholders(theirs[k] ?? '').join())
    expect(wrong).toEqual([])
  })
})

// Each group has one meaning. In particular, OAuth state and refresh tokens
// must never inherit the labels for key lifecycle state and reload buttons.
const labels = {
  state: ['encryptionKeys.state'],
  execution: ['forms.executionId'],
  scope: ['acl.scope', 'social.scope'],
  refresh: ['events.refresh', 'policy.refresh', 'signingKeys.refresh', 'jobs.list.refresh'],
} as const
const providers = ['okta', 'box', 'bitbucket', 'exact', 'planningcenter', 'thirtysevensignals', 'untappd', 'bitly']
const wrongExecution: Record<string, RegExp> = {
  ja: /処刑|死刑/, ko: /처형|사형/, zh: /处决|死刑/, pl: /egzekucj/i, nl: /executie/i, tr: /idam/i,
}
const securityKey: Record<string, RegExp> = {
  de: /Sicherheitsschlüssel/i, es: /llaves? de seguridad/i,
  fr: /clés? de sécurité/i, it: /chiav[ei] di sicurezza/i,
}
const hosted = import.meta.glob<{ default: unknown }>('../../../internal/i18n/locales/*.json', { eager: true })

// Short labels where an English fallback is especially easy to miss.
const translatedLabels = new Set([
  'conns.rootAttrs', 'conns.rootNever', 'conns.try.args', 'conns.try.running',
  'quick.copySnippet', 'social.title', 'social.back', 'social.immutable',
  'plannedPreview.logs.anyType', 'plannedPreview.attack.allowList',
  'customDomain.back', 'forms.noExecutions', 'monitor.noExecutions',
])

function untranslated(key: string, source: string, value: string) {
  if (source !== value || key.startsWith('monitor.types.')) return false // shared log inventory
  if (translatedLabels.has(key)) return true
  // Look for prose, excluding placeholders and short technical labels.
  return /\b[A-Za-z]+ [a-z]{2,} [A-Za-z]+\b|^Custom OAuth /.test(source.replace(/\$?\{[^}]*\}/g, ''))
}

function audit(code: string, source: Record<string, string>, target: Record<string, string>, surface: string) {
  const issues: string[] = []
  const review = import.meta.env.VITE_REVIEW_TRANSLATIONS
  for (const [key, english] of Object.entries(source)) {
    const text = target[key]
    const row = [surface, code, key, english, text].join(' | ')
    if (review === code && !key.startsWith('monitor.types.')) console.log(row)
    if (untranslated(key, english, text)) issues.push(row)
    if (surface === 'hosted' && /security keys?\b/i.test(english) && !securityKey[code]?.test(text)) issues.push(row)
    if (surface === 'console' && /\bexecutions?\b/i.test(english) && wrongExecution[code]?.test(text)) issues.push(row)
  }
  expect(issues).toEqual([])
}

describe('translation context', () => {
  it('flags copied prose without treating technical labels as prose', () => {
    expect(untranslated('login.title', 'Sign in to continue', 'Sign in to continue')).toBe(true)
    expect(untranslated('quick.copySnippet', 'Copy {what}', 'Copy {what}')).toBe(true)
    expect(untranslated('id', 'RP ID', 'RP ID')).toBe(false)
  })

  it('covers every console locale', () => {
    expect(Object.keys(terminology).sort()).toEqual(locales.map(l => l.code).filter(c => c !== 'en').sort())
  })

  it.each(Object.entries(terminology))('%s uses the intended console terms', (code, terms) => {
    const target = leaves(catalogs[`./${code}.ts`].default)
    const source = leaves(en)
    for (const term of Object.keys(labels) as (keyof typeof labels)[]) {
      for (const key of labels[term]) expect(target[key], key).toBe(terms[term])
    }
    for (const name of providers) {
      const key = 'social.strategies.' + name
      expect(target[key], key).toBe(source[key])
    }
    audit(code, source, target, 'console')
  })

  const prefix = '../../../internal/i18n/locales/'
  const english = leaves(hosted[prefix + 'en.json'].default)
  for (const [path, catalog] of Object.entries(hosted)) {
    const code = path.slice(prefix.length, -5)
    if (code === 'en') continue
    it(`${code} checks hosted login, errors and email`, () => {
      audit(code, english, leaves(catalog.default), 'hosted')
    })
  }
})
