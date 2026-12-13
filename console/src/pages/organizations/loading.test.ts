import { afterEach, describe, expect, it } from 'vitest'
import { flushPromises } from '@vue/test-utils'
import { expectLoadingStates, expectReloadKeepsRows, mountAt, openTab, spinners, topDialog } from '../../test/mount'
import type { Call, Reply } from '../../test/services'
import OrgList from './List.vue'
import OrgDetail from './Detail.vue'
import RoleList from '../roles/List.vue'
import RoleDetail from '../roles/Detail.vue'

afterEach(() => { document.body.innerHTML = '' })

const down = { status: 500, body: { statusCode: 500, error: 'x', message: 'down' } }
const org = { id: 'org_1', name: 'acme-corp', display_name: 'Acme Corp' }
const role = { id: 'rol_1', name: 'Editors', description: 'A role' }
function only(path: string, body: unknown) {
  return {
    hold: (c: Call) => new URL(c.url).pathname !== path,
    reply: (c: Call) => (new URL(c.url).pathname === path ? { status: 200, body } : down),
    within: '[role=tabpanel][data-state=active]',
  }
}

describe('organizations loading states', () => {
  it('list', () => expectLoadingStates(OrgList, '/t/acme/organizations'))
  it('detail', () => expectLoadingStates(OrgDetail, '/t/acme/organizations/org_1'))
  // Settings and Branding read the organization again for their own form.
  it.each(['Connections', 'Members', 'Invitations', 'Applications', 'API Grants', 'Discovery Domains'])('%s tab', (name) =>
    expectLoadingStates(OrgDetail, '/t/acme/organizations/org_1', { ...only('/api/v2/organizations/org_1', org), open: () => openTab(name) }))
})

describe('roles loading states', () => {
  it('list', () => expectLoadingStates(RoleList, '/t/acme/roles'))
  it('detail', () => expectLoadingStates(RoleDetail, '/t/acme/roles/rol_1'))
  it.each(['Permissions', 'Users', 'Groups'])('%s tab', (name) =>
    expectLoadingStates(RoleDetail, '/t/acme/roles/rol_1', { ...only('/api/v2/roles/rol_1', role), open: () => openTab(name) }))
  it('keeps the roles dimmed while the next page loads', () =>
    expectReloadKeepsRows(RoleList, '/t/acme/roles', (_c, n) => ({ status: 200, body: { roles: Array.from({ length: 3 }, (_, i) => ({ id: `rol_${n}${i}`, name: `r${n}${i}`, description: '' })), total: 60, start: 0, limit: 50 } }), 'Next'))
  it('shows a small spinner in the delete dialog while it counts affected users', async () => {
    let release: (() => void) | undefined
    const { wrapper } = await mountAt(RoleDetail, '/t/acme/roles/rol_1', (c) => {
      if (c.url.includes('/users')) return new Promise<Reply>((r) => { release = () => r({ status: 200, body: { users: [], total: 42, start: 0, limit: 1 } }) })
      return { status: 200, body: role }
    })
    await wrapper.findAll('button').find((b) => b.text() === 'Delete role')!.trigger('click')
    await flushPromises()
    expect(topDialog()!.querySelector('.spinner-sm[role=status]')).not.toBeNull()
    expect(topDialog()!.textContent).not.toMatch(/^Loading…$/m)
    release!()
    await flushPromises()
    expect(topDialog()!.textContent).toContain('42 users')
    expect(spinners()).toEqual([])
    wrapper.unmount()
  })

  // Paged tabs keep their rows, dimmed, while the next page loads.
  it('role Users tab keeps its rows while the next page loads', () =>
    expectReloadKeepsRows(RoleDetail, '/t/acme/roles/rol_1', (c, n) => new URL(c.url).pathname.endsWith('/users')
      ? { status: 200, body: { users: Array.from({ length: 3 }, (_, i) => ({ user_id: `auth0|u${n}${i}`, email: `u${n}${i}@example.test` })), total: 60, start: 0, limit: 50 } }
      : { status: 200, body: role }, 'Next', { open: () => openTab('Users') }))
  it('organization Members tab keeps its rows while the next page loads', () =>
    expectReloadKeepsRows(OrgDetail, '/t/acme/organizations/org_1', (c, n) => new URL(c.url).pathname.endsWith('/members')
      ? { status: 200, body: { members: Array.from({ length: 3 }, (_, i) => ({ user_id: `auth0|m${n}${i}`, email: `m${n}${i}@example.test` })), total: 60, start: 0, limit: 50 } }
      : { status: 200, body: org }, 'Next', { open: () => openTab('Members'), row: '.card.row' }))

  // A new filter keeps the shown organizations, dimmed, until the answer.
  it('organization filter keeps the shown rows while it searches', async () => {
    let hold = false
    const { wrapper } = await mountAt(OrgList, '/t/acme/organizations', () => hold ? new Promise(() => {}) : { status: 200, body: { organizations: [org], next: '' } })
    hold = true
    await wrapper.get('#organization-filter').setValue('name:acme'); await flushPromises()
    const region = wrapper.get('[aria-busy="true"]')
    expect(region.text()).toContain('acme-corp')
    expect(region.find('.loading-content.is-dimmed').exists()).toBe(true)
    wrapper.unmount()
  })
})
