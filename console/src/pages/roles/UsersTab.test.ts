import { defineComponent, h } from 'vue'
import { flushPromises } from '@vue/test-utils'
import { afterEach, expect, it, vi } from 'vitest'
import { mountAt } from '../../test/mount'
import { tenant } from '../../test/services'
import UsersTab from './UsersTab.vue'
afterEach(() => {
  document.body.innerHTML = ''
})
it('assigns a user to a role and removes membership through the user roles endpoint', async () => {
  let assigned = false
  const page = defineComponent({ render: () => h(UsersTab, { tenant: tenant('acme'), roleId: 'rol_1' }) })
  const { wrapper, calls } = await mountAt(page, '/t/acme/roles/rol_1', (c) => {
    if (new URL(c.url).pathname.endsWith('/api/v2/users')) {
      expect(new URL(c.url).searchParams.get('q')).toContain('name:Ali*')
      return { status: 200, body: { users: [{ user_id: 'auth0|1', name: 'Alice', email: 'alice@example.test' }], total: 1 } }
    }
    if (c.method === 'POST') {
      assigned = true
      return { status: 200 }
    }
    if (c.method === 'DELETE') {
      assigned = false
      return { status: 204 }
    }
    return {
      status: 200,
      body: {
        users: assigned ? [{ user_id: 'auth0|1', name: 'Alice', email: 'alice@example.test' }] : [],
        start: 0,
        limit: 20,
        total: assigned ? 21 : 0,
      },
    }
  })
  const input = wrapper.get('#role-user-search')
  await input.setValue('Ali')
  expect(wrapper.get('button[type=submit]').attributes('disabled')).toBeDefined()
  await vi.waitFor(() => expect(document.querySelector('[role=option]')?.textContent).toContain('alice@example.test'))
  document.querySelector<HTMLElement>('[role=option]')!.click()
  await flushPromises()
  expect(wrapper.get('button[type=submit]').attributes('disabled')).toBeUndefined()
  await wrapper.get('form').trigger('submit')
  await flushPromises()
  expect(calls.find((c) => c.method === 'POST')!.body).toEqual({ users: ['auth0|1'] })
  expect(wrapper.text()).toContain('Alice')
  await wrapper
    .findAll('button')
    .find((b) => b.text() === 'Next')!
    .trigger('click')
  await flushPromises()
  expect(calls.at(-1)!.url).toContain('page=1')
  await wrapper
    .findAll('button')
    .find((b) => b.text() === 'Remove user')!
    .trigger('click')
  await flushPromises()
  expect(calls.find((c) => c.method === 'DELETE')!.url).toContain('/users/auth0%7C1/roles')
  expect(calls.find((c) => c.method === 'DELETE')!.body).toEqual({ roles: ['rol_1'] })
  wrapper.unmount()
})

it('keeps old results inert during reload and ignores a late search response', async () => {
  const page = defineComponent({ render: () => h(UsersTab, { tenant: tenant('acme'), roleId: 'rol_1' }) })
  const held: ((name: string) => void)[] = []
  const { wrapper } = await mountAt(page, '/t/acme/roles/rol_1', (c) => {
    if (new URL(c.url).pathname !== '/api/v2/users') return { status: 200, body: { users: [], total: 0 } }
    return new Promise(resolve => held.push(name => resolve({
      status: 200, body: { users: [{ user_id: 'auth0|' + name, name }], total: 1 },
    })))
  })
  const input = wrapper.get('#role-user-search')
  const option = () => document.querySelector('[role=option]')
  await input.setValue('A')
  await vi.waitFor(() => expect(held).toHaveLength(1))
  expect(document.querySelector('[role=listbox] [role=status]')).toBeTruthy()
  held[0]('Alice')
  await flushPromises()
  expect(option()?.textContent).toContain('Alice')
  await input.setValue('B')
  await vi.waitFor(() => expect(held).toHaveLength(2))
  expect(option()?.closest('[inert]')).toBeTruthy()
  expect(option()?.closest('[aria-busy=true]')).toBeTruthy()
  await input.setValue('C')
  await vi.waitFor(() => expect(held).toHaveLength(3))
  held[2]('Carol')
  await flushPromises()
  held[1]('Bob')
  await flushPromises()
  expect(option()?.textContent).toContain('Carol')
  expect(wrapper.get('button[type=submit]').attributes('disabled')).toBeDefined()
  wrapper.unmount()
})
