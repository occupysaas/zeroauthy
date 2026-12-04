import type { SystemTenant } from '../api/client'

// normalizeDomain matches the server's host normalization closely enough
// for inline checks: lower case, no surrounding space or trailing dot, no
// :443. The server stays the authority.
export function normalizeDomain(d: string): string {
  let h = d.trim().toLowerCase()
  if (h.endsWith(':443')) h = h.slice(0, -4)
  return h.replace(/\.$/, '').replace(/\.:/, ':')
}

const label = '[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?'
const hostPattern = new RegExp(`^${label}(\\.${label})*(:\\d{1,5})?$`)

export function validDomain(d: string): boolean {
  return d.length <= 253 && hostPattern.test(d)
}

// exampleDomain suggests a domain beside the console's own host:
// acme.example.com for a console on system.example.com.
export function exampleDomain(name: string, host = globalThis.location?.hostname ?? 'example.com'): string {
  const labels = host.split('.')
  const parent = labels.length >= 2 ? labels.slice(1).join('.') : host
  return `${name || 'login'}.${parent}`
}

// RowStatus is one domain's probe result.
export interface RowStatus { ok: boolean; reason?: string }

export type DomainProblem =
  | { kind: 'invalid'; domain: string }
  | { kind: 'duplicate'; domain: string }
  | { kind: 'taken'; domain: string; tenant: string }

// domainProblems checks each row: a host name, listed once (counting the
// implicit host), and not used by another tenant. Empty rows are ignored.
export function domainProblems(rows: string[], tenants: SystemTenant[], self = '', implicit = ''): (DomainProblem | undefined)[] {
  const seen = new Set<string>(implicit ? [normalizeDomain(implicit)] : [])
  return rows.map((row) => {
    const d = normalizeDomain(row)
    if (!d) return undefined
    if (!validDomain(d)) return { kind: 'invalid', domain: d }
    if (seen.has(d)) return { kind: 'duplicate', domain: d }
    seen.add(d)
    const owner = tenants.find((t) => t.name !== self && (t.host === d || t.domains.includes(d)))
    return owner ? { kind: 'taken', domain: d, tenant: owner.name } : undefined
  })
}

// cleanDomains is what a form sends: normalized, non-empty rows.
export function cleanDomains(rows: string[]): string[] {
  return rows.map(normalizeDomain).filter(Boolean)
}
