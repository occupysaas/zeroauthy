import { readdirSync, readFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { describe, expect, it } from 'vitest'
import allowlist from './loading-allowlist.json'

// Every console area filled by a GET shows a spinner while it loads
// (AGENTS.md, "Console UI rules"). This guard fails on a component that
// reads API data and renders neither Spinner nor LoadingRegion, and on any
// "Loading…" rendered as plain text. loading-allowlist.json only shrinks:
// an entry that would now pass fails the guard until it is removed.

const src = resolve(process.cwd(), 'src')
function walk(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? walk(join(dir, e.name)) : [join(dir, e.name)]))
}
const rel = (f: string) => f.slice(src.length + 1)
const vue = walk(src).filter((f) => f.endsWith('.vue'))

// A read: an API client GET method, a load helper, or a shared reader
// (settings and attack-protection panels, phone providers, domain status).
const read = /\bapi\.(list|get|all|search|read)[A-Z]\w*\(|\b(usePanel|useLoad|useDomainStatus)\(|\bpanel\.load\(|\bproviders\(api\b/
// DomainStatusIcon (and DomainRows, through it) renders the domain check's spinner.
const spinner = /<(Spinner|LoadingRegion|DomainStatusIcon|DomainRows)\b/
const plainLoading = /t\('loading'\)/

function problems(file: string): string[] {
  if (file.endsWith('ui/Spinner.vue')) return []
  const text = readFileSync(file, 'utf8')
  const out: string[] = []
  if (plainLoading.test(text)) out.push("renders t('loading') as text; use Spinner")
  if (read.test(text) && !spinner.test(text)) out.push('reads API data without Spinner or LoadingRegion')
  return out
}

const allowed = allowlist as Record<string, string>

describe('loading guard', () => {
  it('finds no read without a spinner outside the allowlist', () => {
    const offenders = vue.map((f) => [rel(f), problems(f)] as const).filter(([f, p]) => p.length && !(f in allowed)).map(([f, p]) => `${f}: ${p.join('; ')}`)
    expect(offenders).toEqual([])
  })

  it('has no allowlist entry that now passes or no longer exists', () => {
    const files = new Set(vue.map(rel))
    const stale = Object.keys(allowed).filter((f) => !files.has(f) || problems(join(src, f)).length === 0)
    expect(stale).toEqual([])
  })

  it('gives every allowlist entry a reason', () => {
    expect(Object.entries(allowed).filter(([, why]) => !/^(pending: plan console-loading-states Task \d+|data from parent: \S+\.vue|write flow: .+)/.test(why))).toEqual([])
  })
})
