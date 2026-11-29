import { expect, it } from 'vitest'
import { flushPromises } from '@vue/test-utils'
import { defineComponent, h } from 'vue'
import { mountAt } from '../../test/mount'
import { tenant } from '../../test/services'
import EffectivePermissions from './EffectivePermissions.vue'

it('shows effective roles and the chosen API\'s permissions with their sources', async () => {
  const page = defineComponent({ render: () => h(EffectivePermissions, { tenant: tenant('acme'), userId: 'auth0|u1' }) })
  const { wrapper: w, calls } = await mountAt(page, '/t/acme/users/auth0%7Cu1', (c) => {
    const u = new URL(c.url)
    if (u.pathname.endsWith('/effective-roles')) return { status: 200, body: { roles: [{ id: 'rol_1', name: 'Editors', description: '', sources: ['direct', 'groups'] }] } }
    if (u.pathname.endsWith('/effective-permissions')) return { status: 200, body: { permissions: [{ resource_server_identifier: u.searchParams.get('resource_server_identifier'), permission_name: 'read:docs', description: 'Read docs', sources: ['roles'] }] } }
    return { status: 200, body: { resource_servers: [{ id: 'rs1', identifier: 'https://docs.test/', name: 'Docs' }], total: 1 } }
  })
  await flushPromises()
  expect(w.text()).toContain('Editors'); expect(w.text()).toContain('Direct, Groups')
  expect(w.text()).toContain('read:docs'); expect(w.text()).toContain('Roles')
  expect(calls.some(c => new URL(c.url).searchParams.get('resource_server_identifier') === 'https://docs.test/')).toBe(true)
  w.unmount()
})
