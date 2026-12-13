import { afterEach, describe, it } from 'vitest'
import { chooseStrategy, expectLoadingStates, expectReloadKeepsRows, openTab } from '../../test/mount'
import { connection, type Call } from '../../test/services'
import List from './List.vue'
import Detail from './Detail.vue'
import Create from './Create.vue'
import PasswordlessEmail from './PasswordlessEmail.vue'
import PasswordlessSMS from './PasswordlessSMS.vue'
import SocialList from './social/List.vue'
import SocialDetail from './social/Detail.vue'
import SocialCreate from './social/Create.vue'

afterEach(() => { document.body.innerHTML = '' })

const down = { status: 500, body: { statusCode: 500, error: 'x', message: 'down' } }
// only answers the connection itself; every other read is the one under test.
function only(id: string, strategy: string) {
  const path = `/api/v2/connections/${id}`
  return {
    hold: (c: Call) => new URL(c.url).pathname !== path,
    reply: (c: Call) => (new URL(c.url).pathname === path ? { status: 200, body: connection(id, { strategy, name: 'conn' }) } : down),
    within: '[role=tabpanel][data-state=active]',
  }
}

describe('connections loading states', () => {
  it('database list', () => expectLoadingStates(List, '/t/acme/connections'))
  it('database detail', () => expectLoadingStates(Detail, '/t/acme/connections/con_1'))
  it('database applications tab', () => expectLoadingStates(Detail, '/t/acme/connections/con_1', { ...only('con_1', 'auth0'), open: () => openTab('Applications') }))
  it('database password tab passkeys', () => expectLoadingStates(Detail, '/t/acme/connections/con_1', { ...only('con_1', 'auth0'), open: () => openTab('Password policy') }))
  it('create database connection (application list)', () => expectLoadingStates(Create, '/t/acme/connections/new'))
  it('passwordless email', () => expectLoadingStates(PasswordlessEmail, '/t/acme/passwordless/email'))
  it('passwordless SMS', () => expectLoadingStates(PasswordlessSMS, '/t/acme/passwordless/sms'))
  it('social list', () => expectLoadingStates(SocialList, '/t/acme/social'))
  it('social detail', () => expectLoadingStates(SocialDetail, '/t/acme/social/con_g'))
  it('social create (application list)', () => expectLoadingStates(SocialCreate, '/t/acme/social/new', { open: (w) => chooseStrategy(w, 'google-oauth2') }))
  it('social applications tab', () => expectLoadingStates(SocialDetail, '/t/acme/social/con_g', { ...only('con_g', 'google-oauth2'), open: () => openTab('Applications') }))
  it('AD settings status', () => expectLoadingStates(SocialDetail, '/t/acme/enterprise/con_ad', only('con_ad', 'ad')))
  it('OIDC keys tab', () => expectLoadingStates(SocialDetail, '/t/acme/enterprise/con_o', { ...only('con_o', 'oidc'), open: () => openTab('Keys') }))
  it('SCIM provisioning tab', () => expectLoadingStates(SocialDetail, '/t/acme/enterprise/con_s', { ...only('con_s', 'samlp'), open: () => openTab('Provisioning') }))
  it('Workspace directory sync tab', () => expectLoadingStates(SocialDetail, '/t/acme/enterprise/con_w', { ...only('con_w', 'google-apps'), open: () => openTab('Provisioning') }))
})

it('keeps the database connections dimmed while the next page loads', () =>
  expectReloadKeepsRows(List, '/t/acme/connections', (c, n) => (new URL(c.url).pathname === '/api/v2/connections' ? { status: 200, body: { connections: Array.from({ length: 3 }, (_, i) => connection(`con_${n}${i}`, { strategy: 'auth0' })), total: 60, start: 0, limit: 50 } } : { status: 200, body: [] }), 'Next'))
