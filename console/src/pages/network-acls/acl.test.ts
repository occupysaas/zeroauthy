import { expect, it } from 'vitest'
import { evaluate, parseIP, unevaluable, type NetworkAcl } from './acl'

const acl = (id: string, priority: number, rule: NetworkAcl['rule'], active = true): NetworkAcl => ({ id, description: id, active, priority, rule })
const sample = (ip: string, host = 'acme.example.test', userAgent = '') => ({ ip, host, userAgent, scope: 'authentication' as const })

it('parses IPv4 and IPv6 addresses', () => {
  expect(parseIP('192.0.2.1')).toEqual([32, 3221225985n])
  expect(parseIP('2001:db8::1')?.[0]).toBe(128)
  expect(parseIP('::ffff:192.0.2.1')?.[0]).toBe(128)
  for (const bad of ['256.0.0.1', '1.2.3', '2001:db8::1::2', 'x', '']) expect(parseIP(bad), bad).toBeUndefined()
})

it('evaluates like the server: priority, first match, monitoring, not_match, unevaluable', () => {
  const acls = [
    acl('watch', 1, { action: { log: true }, scope: 'tenant', match_all: true }),
    acl('office', 5, { action: { allow: true }, scope: 'tenant', match: { ipv4_cidrs: ['198.51.100.0/24'], ipv6_cidrs: ['2001:db8::/32'] } }),
    acl('geo', 6, { action: { block: true }, scope: 'tenant', match: { geo_country_codes: ['FR'] } }),
    acl('host', 8, { action: { block: true }, scope: 'tenant', match: { hostnames: ['acme.example.test'] }, not_match: { user_agents: ['probe/1'] } }),
    acl('mgmt', 2, { action: { block: true }, scope: 'management', match_all: true }),
  ]
  expect(evaluate(acls, sample('198.51.100.9'))).toEqual({ action: 'allow', rule: 'office', monitored: ['watch'] })
  expect(evaluate(acls, sample('2001:db8::5'))).toMatchObject({ action: 'allow', rule: 'office' })
  expect(evaluate(acls, sample('192.0.2.1'))).toMatchObject({ action: 'block', rule: 'host' })
  expect(evaluate(acls, sample('192.0.2.1', 'acme.example.test:443', 'probe/1'))).toMatchObject({ action: 'none' })
  expect(evaluate(acls, sample('192.0.2.1', 'login.acme.test'))).toMatchObject({ action: 'none', monitored: ['watch'] })
  expect(evaluate(acls, { ...sample('192.0.2.1'), scope: 'management' })).toMatchObject({ action: 'block', rule: 'mgmt' })
  expect(unevaluable(acls[2].rule)).toEqual(['geo_country_codes'])
})
