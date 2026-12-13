import { afterEach, describe, it } from 'vitest'
import { expectLoadingStates, expectReloadKeepsRows, openTab } from '../../test/mount'
import { client, type Call } from '../../test/services'
import List from './List.vue'
import Detail from './Detail.vue'

afterEach(() => { document.body.innerHTML = '' })

const app = (c: Call) => (new URL(c.url).pathname === '/api/v2/clients/m1' ? { status: 200, body: client('m1', { name: 'Billing job', app_type: 'non_interactive', is_first_party: true }) } : { status: 500, body: { statusCode: 500, error: 'x', message: 'down' } })
const notApp = (c: Call) => new URL(c.url).pathname !== '/api/v2/clients/m1'

describe('applications loading states', () => {
  it('list', () => expectLoadingStates(List, '/t/acme/applications'))
  it('detail', () => expectLoadingStates(Detail, '/t/acme/applications/m1'))
  it('quick start tab', () => expectLoadingStates(Detail, '/t/acme/applications/m1', { hold: notApp, reply: app, within: '[role=tabpanel][data-state=active]' }))
  it.each([
    ['Advanced'],
    ['Credentials'],
    ['APIs'],
    ['Connections'],
    ['Refresh tokens'],
  ])('%s tab', (tab) => expectLoadingStates(Detail, '/t/acme/applications/m1', { hold: notApp, reply: app, within: '[role=tabpanel][data-state=active]', open: () => openTab(tab) }))
})

it('keeps the rows dimmed while the next page loads', () =>
  expectReloadKeepsRows(List, '/t/acme/applications', (_c, n) => ({ status: 200, body: { clients: Array.from({ length: 3 }, (_, i) => client(`c${n}${i}`)), total: 60, start: 0, limit: 50 } }), 'Next'))
