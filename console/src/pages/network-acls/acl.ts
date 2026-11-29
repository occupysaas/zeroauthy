// Local evaluation of network ACL rules for the console's test panel. It
// mirrors internal/netacl (Plan 38c): ascending priority, first match;
// monitoring (log) rules count and continue; signals AND'ed, values OR'ed,
// IPv4 and IPv6 lists one signal; geo, ASN and auth0_managed never match.
import type { NetworkAcl, Rule, Signals } from '../../api/networkAcls'
export type { NetworkAcl, Rule, Signals }
export interface Sample { ip: string; host: string; userAgent: string; scope: 'management' | 'authentication' | 'dynamic_client_registration' | 'other' }
export interface Outcome { action: 'none' | 'block' | 'allow' | 'redirect'; rule?: string; monitored: string[] }

const unevaluableKeys = ['asns', 'auth0_managed', 'geo_country_codes', 'geo_subdivision_codes'] as const

/** The stored signals zeroauthy never evaluates (LR38c-1, LR38c-2). */
export function unevaluable(rule: Rule): string[] {
  const out = new Set<string>()
  for (const s of [rule.match, rule.not_match]) for (const k of unevaluableKeys) if (s?.[k]) out.add(k)
  return [...out].sort()
}

export function actionOf(rule: Rule): 'block' | 'allow' | 'log' | 'redirect' {
  return rule.action.block ? 'block' : rule.action.allow ? 'allow' : rule.action.redirect ? 'redirect' : 'log'
}

/** parseIP returns [bits, value] for an IPv4 or IPv6 address, or undefined. */
export function parseIP(text: string): [32 | 128, bigint] | undefined {
  const s = text.trim()
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(s)) {
    const parts = s.split('.').map(Number)
    if (parts.some(p => p > 255)) return undefined
    return [32, parts.reduce((a, p) => (a << 8n) | BigInt(p), 0n)]
  }
  if (!s.includes(':') || !/^[0-9a-fA-F:.]+$/.test(s)) return undefined
  let head = s, tail = ''
  const dbl = s.indexOf('::')
  if (dbl >= 0) { if (s.indexOf('::', dbl + 1) >= 0) return undefined; head = s.slice(0, dbl); tail = s.slice(dbl + 2) }
  const groups = (h: string) => (h === '' ? [] : h.split(':'))
  const toWords = (gs: string[]): number[] | undefined => {
    const out: number[] = []
    for (const [i, g] of gs.entries()) {
      if (g.includes('.') && i === gs.length - 1) {
        const v4 = parseIP(g); if (!v4 || v4[0] !== 32) return undefined
        out.push(Number(v4[1] >> 16n), Number(v4[1] & 0xffffn))
      } else if (/^[0-9a-fA-F]{1,4}$/.test(g)) out.push(parseInt(g, 16))
      else return undefined
    }
    return out
  }
  const h = toWords(groups(head)), t = toWords(groups(tail))
  if (!h || !t) return undefined
  const fill = 8 - h.length - t.length
  if (dbl >= 0 ? fill < 1 : fill !== 0) return undefined
  const words = [...h, ...Array(fill).fill(0), ...t]
  return [128, words.reduce((a, w) => (a << 16n) | BigInt(w), 0n)]
}

function inCIDR(addr: [number, bigint], cidr: string): boolean {
  const [ip, len] = cidr.split('/')
  const net = parseIP(ip)
  if (!net || net[0] !== addr[0]) return false
  const bits = len === undefined ? net[0] : Number(len)
  if (!Number.isInteger(bits) || bits < 0 || bits > net[0]) return false
  const shift = BigInt(net[0] - bits)
  return addr[1] >> shift === net[1] >> shift
}

function hostOnly(h: string): string {
  const s = h.trim().toLowerCase().replace(/\.$/, '')
  if (s.startsWith('[')) return s.slice(1, s.indexOf(']'))
  return s.split(':').length === 2 ? s.split(':')[0] : s
}

function matches(s: Signals, r: Sample): boolean {
  const ip = parseIP(r.ip)
  if (s.ipv4_cidrs || s.ipv6_cidrs) {
    if (!ip || ![...(s.ipv4_cidrs ?? []), ...(s.ipv6_cidrs ?? [])].some(c => inCIDR(ip, c))) return false
  }
  // The panel has no separate TCP peer: the sample IP stands for both.
  if (s.connecting_ipv4_cidrs || s.connecting_ipv6_cidrs) {
    if (!ip || ![...(s.connecting_ipv4_cidrs ?? []), ...(s.connecting_ipv6_cidrs ?? [])].some(c => inCIDR(ip, c))) return false
  }
  if (s.hostnames && !s.hostnames.some(h => h.toLowerCase() === hostOnly(r.host))) return false
  if (s.user_agents && !(r.userAgent && s.user_agents.includes(r.userAgent))) return false
  if (s.ja3_fingerprints || s.ja4_fingerprints) return false // not part of a sample
  return true
}

function covers(scope: Rule['scope'], s: Sample['scope']): boolean {
  return scope === 'tenant' || scope === s
}

/** evaluate applies the active ACLs to a sample request. */
export function evaluate(acls: NetworkAcl[], r: Sample): Outcome {
  const monitored: string[] = []
  const sorted = acls.filter(a => a.active).sort((a, b) => a.priority - b.priority || a.id.localeCompare(b.id))
  for (const a of sorted) {
    const rule = a.rule
    if (!covers(rule.scope, r.scope) || unevaluable(rule).length) continue
    if (!rule.match_all) {
      if (rule.match && !matches(rule.match, r)) continue
      if (rule.not_match && matches(rule.not_match, r)) continue
    }
    const action = actionOf(rule)
    if (action === 'log') { monitored.push(a.id); continue }
    return { action, rule: a.id, monitored }
  }
  return { action: 'none', monitored }
}
