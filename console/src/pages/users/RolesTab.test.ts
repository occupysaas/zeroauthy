import { defineComponent, h, ref } from 'vue'
import { flushPromises } from '@vue/test-utils'
import { afterEach, expect, it, vi } from 'vitest'
import { mountAt } from '../../test/mount'
import { tenant, type Reply } from '../../test/services'
import RolesTab from './RolesTab.vue'

afterEach(() => {
  document.body.innerHTML = ''
})
it('assigns and removes roles through user-role endpoints and pages current assignments', async () => {
  const page = defineComponent({ render: () => h(RolesTab, { tenant: tenant('acme'), user: { user_id: 'auth0|1' } }) })
  let assigned = false
  const { wrapper, calls } = await mountAt(page, '/t/acme/users/auth0%7C1', (c) => {
    if (c.method === 'POST') {
      assigned = true
      return { status: 204 }
    }
    if (c.method === 'DELETE') {
      assigned = false
      return { status: 204 }
    }
    if (new URL(c.url).pathname === '/api/v2/roles')
      return { status: 200, body: { roles: [{ id: 'rol_1', name: 'Editors', description: '' }], total: 1 } }
    return {
      status: 200,
      body: { roles: assigned ? [{ id: 'rol_1', name: 'Editors', description: '' }] : [], total: assigned ? 21 : 0, start: 0, limit: 20 },
    }
  })
  await wrapper.get('#assign-role').setValue('Edit')
  await vi.waitFor(() => expect(document.querySelector('[role=option]')?.textContent).toContain('Editors'))
  expect(calls.some(c => c.method === 'POST')).toBe(false)
  expect(new URL(calls.at(-1)!.url).searchParams.get('name_filter')).toBe('Edit')
  expect(wrapper.findAll('button').some(b => b.text() === 'Assign role')).toBe(false)
  document.querySelector<HTMLElement>('[role=option]')!.click()
  await flushPromises()
  expect(calls.find((c) => c.method === 'POST')!.body).toEqual({ roles: ['rol_1'] })
  await wrapper
    .findAll('button')
    .find((b) => b.text() === 'Next')!
    .trigger('click')
  await flushPromises()
  expect(calls.at(-1)!.url).toContain('page=1')
  await wrapper
    .findAll('button')
    .find((b) => b.text() === 'Remove role')!
    .trigger('click')
  await flushPromises()
  expect(calls.find((c) => c.method === 'DELETE')!.body).toEqual({ roles: ['rol_1'] })
  wrapper.unmount()
})
it('discards a late assignment response after changing tenant and keeps the new controls usable', async () => {
  const selected = ref(tenant('acme'))
  let finish!: (r: Reply) => void
  const page = defineComponent({ render: () => h(RolesTab, { tenant: selected.value, user: { user_id: 'auth0|1' } }) })
  const { wrapper } = await mountAt(page, '/t/acme/users/auth0%7C1', (c) => {
    if (c.method === 'POST')
      return new Promise((r) => {
        finish = r
      })
    return {
      status: 200,
      body: {
        roles:
          new URL(c.url).pathname === '/api/v2/roles'
            ? [{ id: 'rol_1', name: c.url.includes('acme.example.test') ? 'Old role' : 'New role', description: '' }]
            : [],
        total: 0,
        start: 0,
        limit: 20,
      },
    }
  })
  await wrapper.get('#assign-role').setValue('Old')
  await vi.waitFor(() => expect(document.querySelector('[role=option]')?.textContent).toContain('Old role'))
  document.querySelector<HTMLElement>('[role=option]')!.click()
  await flushPromises()
  selected.value = tenant('other')
  await flushPromises()
  finish({ status: 204 })
  await flushPromises()
  expect(wrapper.get('#assign-role').attributes('disabled')).toBeUndefined()
  await wrapper.get('#assign-role').setValue('New')
  await vi.waitFor(() => expect(document.querySelector('[role=option]')?.textContent).toContain('New role'))
  expect(document.querySelector('[role=listbox]')?.textContent).not.toContain('Old role')
  wrapper.unmount()
})
