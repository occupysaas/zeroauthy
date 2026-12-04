import { describe, expect, it } from 'vitest'
import { tenant } from '../test/services'
import { cleanDomains, domainProblems, exampleDomain, normalizeDomain, validDomain } from './domains'

describe('tenant domains', () => {
  it('normalizes like the server', () => {
    expect(normalizeDomain(' Login.Example.COM. ')).toBe('login.example.com')
    expect(normalizeDomain('login.example.com:443')).toBe('login.example.com')
    expect(normalizeDomain('acme.localhost:8443')).toBe('acme.localhost:8443')
  })

  it('accepts host names with an optional port only', () => {
    for (const d of ['login.example.com', 'acme.localhost:8443', 'x.test']) expect(validDomain(d)).toBe(true)
    for (const d of ['https://x.test', 'x.test/path', '-bad.test', 'a..b', 'sp ace.test']) expect(validDomain(d)).toBe(false)
  })

  it('suggests a domain beside the console host', () => {
    expect(exampleDomain('acme', 'system.example.com')).toBe('acme.example.com')
    expect(exampleDomain('', 'system.example.com')).toBe('login.example.com')
    expect(exampleDomain('acme', 'localhost')).toBe('acme.localhost')
  })

  it('finds invalid, duplicate and taken rows', () => {
    const tenants = [tenant('acme', { domains: ['login.acme.test'], host: 'acme.example.com' }), tenant('globex', { domains: ['login.globex.test'] })]
    expect(domainProblems(['login.globex.test', 'LOGIN.globex.test', 'login.acme.test', 'acme.example.com', 'nope/', '', 'new.test'], tenants, 'globex')).toEqual([
      undefined,
      { kind: 'duplicate', domain: 'login.globex.test' },
      { kind: 'taken', domain: 'login.acme.test', tenant: 'acme' },
      { kind: 'taken', domain: 'acme.example.com', tenant: 'acme' },
      { kind: 'invalid', domain: 'nope/' },
      undefined,
      undefined,
    ])
    expect(domainProblems(['globex.example.com'], tenants, 'globex', 'globex.example.com')).toEqual([{ kind: 'duplicate', domain: 'globex.example.com' }])
    expect(cleanDomains([' A.test ', '', 'b.test.'])).toEqual(['a.test', 'b.test'])
  })
})
