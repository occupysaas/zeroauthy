import { flushPromises, type VueWrapper } from '@vue/test-utils'
import { afterEach, expect, it } from 'vitest'
import type { Component } from 'vue'
import type { SystemTenant } from '../../api/client'
import { mountAt, routeNamed } from '../../test/mount'
import type { Call, Reply } from '../../test/services'

const ok = (body: unknown, status = 200): Reply => ({ status, body })
const wrappers: VueWrapper[] = []
afterEach(() => {
  wrappers.splice(0).forEach((w) => w.unmount())
  document.body.innerHTML = ''
})
const profile = { id: 'ssp_1', name: 'Partners', allowed_strategies: ['samlp'] }
const cp = { id: 'cp_1', name: 'Default', connection_name_prefix_template: 'con-{org_name}' }
const path = (c: Call) => new URL(c.url).pathname
function api(c: Call): Reply {
  if (c.method === 'POST' && path(c).endsWith('/self-service-profiles')) return ok({ ...profile, id: 'ssp_new', name: 'New' }, 201)
  if (c.method === 'POST' && path(c).endsWith('/connection-profiles')) return ok({ ...cp, id: 'cp_new' }, 201)
  if (path(c).endsWith('/self-service-profiles')) return ok([profile])
  if (path(c).endsWith('/connection-profiles')) return ok({ connection_profiles: [cp] })
  if (path(c).endsWith('/self-service-profiles/ssp_new')) return ok({ ...profile, id: 'ssp_new', name: 'New' })
  return ok({})
}
const list = routeNamed('self-service')!.component as Component
async function at(p: string, extra: Partial<SystemTenant> = {}) {
  const r = await mountAt(list, '/t/acme' + p, api, extra)
  wrappers.push(r.wrapper)
  await flushPromises()
  return r
}

it('shows two tabs and two create buttons in the title row, with no inline forms', async () => {
  const { wrapper: w } = await at('/self-service')
  expect(w.findAll('[role=tab]').map((t) => t.text())).toEqual(['Profiles', 'Connection profiles'])
  const creates = w.findAll('a.bg-accent')
  expect(creates.map((a) => a.text())).toEqual(['Create profile', 'Create connection profile'])
  expect(creates.map((a) => a.attributes('href'))).toEqual(['/admin/t/acme/self-service/new', '/admin/t/acme/self-service/connection-profiles/new'])
  for (const a of creates) expect(a.element.closest('.row')!.querySelector('h1')).not.toBeNull()
  expect(w.find('#ssso-name').exists()).toBe(false)
  expect(w.find('#cp-name').exists()).toBe(false)
})

it('disables both create buttons on seeded tenants', async () => {
  const { wrapper: w } = await at('/self-service', { seeded: true })
  expect(w.find('a.bg-accent').exists()).toBe(false)
  expect(w.findAll('.row button[disabled]').map((b) => b.text())).toEqual(['Create profile', 'Create connection profile'])
})

it('creates a profile in a modal and opens it', async () => {
  const { wrapper: w, router, calls } = await at('/self-service/new')
  expect(w.get('[role=dialog] h2').text()).toBe('Create profile')
  await w.get('#ssso-name').setValue('New')
  await w.get('[role=dialog] form').trigger('submit')
  await flushPromises()
  expect(calls.find((c) => c.method === 'POST')!.body).toEqual({ name: 'New' })
  expect(router.currentRoute.value.fullPath).toBe('/t/acme/self-service/ssp_new')
})

it('creates a connection profile in a modal and returns to its tab', async () => {
  const { wrapper: w, router, calls } = await at('/self-service/connection-profiles/new')
  const lists = () => calls.filter((c) => c.method === 'GET' && path(c).endsWith('/connection-profiles')).length
  const before = lists()
  expect(w.get('[role=dialog] h2').text()).toBe('Create connection profile')
  await w.get('#cp-name').setValue('Default')
  await w.get('#cp-prefix').setValue('con-{org_name}')
  await w.get('[role=dialog] form').trigger('submit')
  await flushPromises()
  expect(calls.find((c) => c.method === 'POST')!.body).toEqual({ name: 'Default', connection_name_prefix_template: 'con-{org_name}' })
  expect(router.currentRoute.value.name).toBe('self-service')
  expect(router.currentRoute.value.query.tab).toBe('connection-profiles')
  expect(lists()).toBe(before + 1)
})
