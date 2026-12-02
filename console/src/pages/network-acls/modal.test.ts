import { flushPromises, type VueWrapper } from '@vue/test-utils'
import { afterEach, expect, it } from 'vitest'
import type { Component } from 'vue'
import { mountAt, routeNamed } from '../../test/mount'
import type { Call, Reply } from '../../test/services'

const ok = (body: unknown, status = 200): Reply => ({ status, body })
const wrappers: VueWrapper[] = []
afterEach(() => {
  wrappers.splice(0).forEach((w) => w.unmount())
  document.body.innerHTML = ''
})
const office = { id: 'a1', description: 'Office', active: true, priority: 5, rule: { action: { allow: true }, scope: 'tenant', match: { ipv4_cidrs: ['198.51.100.0/24'] } } }
const list = routeNamed('network-acls')!.component as Component
async function at(path: string, handler: (c: Call) => Reply) {
  const r = await mountAt(list, '/t/acme' + path, handler)
  wrappers.push(r.wrapper)
  await flushPromises()
  return r
}

it('opens create as a modal over the list', async () => {
  const { wrapper: w } = await at('/network-acls/new', () => ok([office]))
  expect(w.get('h1').text()).toBe('Network ACLs')
  const dialog = w.get('[role=dialog]')
  expect(dialog.get('h2').text()).toBe('Create ACL')
  expect(dialog.find('#acl-description').exists()).toBe(true)
})

it('opens a deep-linked edit as a modal over the list', async () => {
  const { wrapper: w } = await at('/network-acls/a1', (c) => ok(c.url.endsWith('/network-acls/a1') ? office : [office]))
  expect(w.get('h1').text()).toBe('Network ACLs')
  expect((w.get('[role=dialog] #acl-description').element as HTMLInputElement).value).toBe('Office')
})

it('puts a standard create button in the title row, disabled at the limit', async () => {
  const { wrapper: w } = await at('/network-acls', () => ok([office]))
  const create = w.get('a.bg-accent')
  expect(create.text()).toBe('Create ACL')
  expect(create.element.closest('.row')!.querySelector('h1')).not.toBeNull()
  w.unmount()
  wrappers.pop()
  const ten = Array.from({ length: 10 }, (_, i) => ({ ...office, id: 'a' + i }))
  const { wrapper: full } = await at('/network-acls', () => ok(ten))
  expect(full.find('a.bg-accent').exists()).toBe(false)
  expect(full.get('.row button[disabled]').text()).toBe('Create ACL')
})

it('returns to the list after a create and reloads it', async () => {
  const { wrapper: w, router, calls } = await at('/network-acls/new', (c) => (c.method === 'POST' ? ok({ ...office, id: 'n1' }, 201) : ok([office])))
  const lists = () => calls.filter((c) => c.method === 'GET' && new URL(c.url).pathname === '/api/v2/network-acls').length
  const before = lists()
  await w.get('#acl-description').setValue('Office')
  await w.get('form[data-testid=acl-form]').trigger('submit')
  await flushPromises()
  expect(router.currentRoute.value.name).toBe('network-acls')
  expect(lists()).toBe(before + 1)
})

it('keeps the list and its test panel as they were while a modal opens', async () => {
  const { wrapper: w, router, calls } = await at('/network-acls', () => ok([office]))
  const lists = () => calls.filter((c) => c.method === 'GET' && new URL(c.url).pathname === '/api/v2/network-acls').length
  await w.get('#acl-ip').setValue('198.51.100.7')
  await router.push('/t/acme/network-acls/new')
  await flushPromises()
  expect(lists()).toBe(1)
  expect((w.get('#acl-ip').element as HTMLInputElement).value).toBe('198.51.100.7')
})
