import { afterEach, describe, it } from 'vitest'
import { expectLoadingStates, expectReloadKeepsRows, openTab } from '../../test/mount'
import { resourceServer, type Call } from '../../test/services'
import List from './List.vue'
import Detail from './Detail.vue'

afterEach(() => { document.body.innerHTML = '' })

const isServer = (c: Call) => new URL(c.url).pathname === '/api/v2/resource-servers/r1'
const server = (c: Call) => (isServer(c) ? { status: 200, body: resourceServer('r1', { name: 'Orders', identifier: 'https://orders.test' }) } : { status: 500, body: { statusCode: 500, error: 'x', message: 'down' } })

describe('APIs loading states', () => {
  it('list', () => expectLoadingStates(List, '/t/acme/apis'))
  it('detail', () => expectLoadingStates(Detail, '/t/acme/apis/r1'))
  it('machine-to-machine applications tab', () => expectLoadingStates(Detail, '/t/acme/apis/r1', { hold: (c) => !isServer(c), reply: server, within: '[role=tabpanel][data-state=active]', open: () => openTab('Machine-to-machine applications') }))
})

it('keeps the rows dimmed while the next page loads', () =>
  expectReloadKeepsRows(List, '/t/acme/apis', (c, n) => (new URL(c.url).searchParams.has('page') || n === 1 ? { status: 200, body: { resource_servers: Array.from({ length: 3 }, (_, i) => resourceServer(`r${n}${i}`)), total: 60, start: 0, limit: 50 } } : { status: 200, body: { resource_servers: [], total: 0, start: 0, limit: 50 } }), 'Next'))
