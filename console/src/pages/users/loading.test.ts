import { flushPromises } from '@vue/test-utils'
import { afterEach, describe, expect, it } from 'vitest'
import type { User } from '../../api/client'
import { expectLoadingStates, expectReloadKeepsRows, mountAt, openTab, spinners } from '../../test/mount'
import { connection, type Call, type Reply } from '../../test/services'
import List from './List.vue'
import Detail from './Detail.vue'
import Create from './Create.vue'
import ImportExport from './ImportExport.vue'
import GroupList from '../groups/List.vue'
import GroupDetail from '../groups/Detail.vue'

afterEach(() => { document.body.innerHTML = '' })

const down = { status: 500, body: { statusCode: 500, error: 'x', message: 'down' } }
const user = (id: string): User => ({ user_id: 'auth0|' + id, email: id + '@example.test', identities: [{ connection: 'Users', user_id: id, provider: 'auth0', isSocial: false }], logins_count: 0 })
const page = (users: User[], total = users.length) => ({ status: 200, body: { users, start: 0, limit: 20, length: users.length, total } })
const isUser = (c: Call) => new URL(c.url).pathname === '/api/v2/users/auth0%7Cu1'
const tab = { hold: (c: Call) => !isUser(c), reply: (c: Call) => (isUser(c) ? { status: 200, body: user('u1') } : down), within: '[role=tabpanel][data-state=active]' }

describe('users loading states', () => {
  it('list', () => expectLoadingStates(List, '/t/acme/users'))
  it('detail', () => expectLoadingStates(Detail, '/t/acme/users/auth0%7Cu1'))
  // Identities reads only when the operator searches for an account to link.
  it.each(['MFA', 'Sessions and devices', 'Connected accounts', 'Organizations', 'Roles', 'Groups', 'Permissions', 'Authorized applications', 'Automatic login blocks'])('%s tab', (name) =>
    expectLoadingStates(Detail, '/t/acme/users/auth0%7Cu1', { ...tab, open: () => openTab(name) }))
  it('create (connection select)', () => expectLoadingStates(Create, '/t/acme/users/new'))
  it('import and export (connection selects and jobs)', () => expectLoadingStates(ImportExport, '/t/acme/users/import-export'))
  it('groups list', () => expectLoadingStates(GroupList, '/t/acme/groups'))
  it('group detail', () => expectLoadingStates(GroupDetail, '/t/acme/groups/grp_1'))

  it('keeps the users dimmed while the next page loads', () =>
    expectReloadKeepsRows(List, '/t/acme/users', (c, n) => (new URL(c.url).pathname === '/api/v2/users' ? page(Array.from({ length: 3 }, (_, i) => user(`u${n}${i}`)), 60) : { status: 200, body: { connections: [], start: 0, limit: 100, total: 0 } }), 'Next'))

  it('disables the connection filter with a spinner until the connections load', async () => {
    let release: (() => void) | undefined
    const { wrapper } = await mountAt(List, '/t/acme/users', (c) => {
      if (new URL(c.url).pathname === '/api/v2/connections') return new Promise<Reply>((r) => { release = () => r({ status: 200, body: { connections: [connection('c0')], start: 0, limit: 100, total: 1 } }) })
      return page([user('u1')])
    })
    const field = wrapper.get('#users-connection')
    expect(field.attributes('disabled')).toBeDefined()
    expect(field.element.parentElement!.parentElement!.querySelector('.spinner[role=status]')).not.toBeNull()
    release!()
    await flushPromises()
    expect(wrapper.get('#users-connection').attributes('disabled')).toBeUndefined()
    expect(spinners()).toEqual([])
    wrapper.unmount()
  })

  // Review focus 1: a superseded search never shows, and its answer never
  // ends the newer search's spinner.
  it('keeps the spinner until the newer search answers and never shows the older one', async () => {
    const pending: Record<string, (r: Reply) => void> = {}
    const { wrapper, router } = await mountAt(List, '/t/acme/users', (c) => {
      const u = new URL(c.url)
      if (u.pathname !== '/api/v2/users') return { status: 200, body: { connections: [], start: 0, limit: 100, total: 0 } }
      const q = u.searchParams.get('q') ?? ''
      if (!q) return page([user('first')])
      return new Promise<Reply>((r) => { pending[q] = r })
    })
    await router.push({ query: { q: 'old' } })
    await flushPromises()
    await router.push({ query: { q: 'new' } })
    await flushPromises()
    expect(wrapper.find('[aria-busy="true"] .spinner[role=status]').exists()).toBe(true)
    pending.old!(page([user('stale')]))
    await flushPromises()
    expect(wrapper.find('[aria-busy="true"] .spinner[role=status]').exists()).toBe(true)
    expect(wrapper.text()).not.toContain('stale@example.test')
    pending.new!(page([user('fresh')]))
    await flushPromises()
    expect(spinners()).toEqual([])
    expect(wrapper.text()).toContain('fresh@example.test')
    expect(wrapper.text()).not.toContain('stale@example.test')
    wrapper.unmount()
  })
})
