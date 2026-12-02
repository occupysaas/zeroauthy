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
const stream = { id: 'ls_1', name: 'Audit', type: 'http', status: 'active', sink: { httpEndpoint: 'https://sink.example.test' } }
const list = routeNamed('log-streams')!.component as Component
const isList = (c: Call) => c.method === 'GET' && new URL(c.url).pathname === '/api/v2/log-streams'
async function at(path: string, handler: (c: Call) => Reply) {
  const r = await mountAt(list, '/t/acme' + path, handler)
  wrappers.push(r.wrapper)
  await flushPromises()
  return r
}
const api = (c: Call) => (c.method === 'POST' ? ok({ ...stream, id: 'ls_2' }, 201) : new URL(c.url).pathname.endsWith('/ls_1') ? ok(stream) : new URL(c.url).pathname.endsWith('/status') ? ok([]) : ok([stream]))

it('opens create as a wide modal over the list', async () => {
  const { wrapper: w } = await at('/log-streams/new', api)
  expect(w.get('h1').text()).toBe('Log streams')
  expect(w.get('.dialog.wide h2').text()).toBe('Create log stream')
  expect(w.find('[role=dialog] #stream-name').exists()).toBe(true)
})

it('opens a deep-linked edit as a modal over the list', async () => {
  const { wrapper: w } = await at('/log-streams/ls_1', api)
  expect(w.get('h1').text()).toBe('Log streams')
  expect((w.get('[role=dialog] #stream-name').element as HTMLInputElement).value).toBe('Audit')
})

it('puts a standard create button in the title row', async () => {
  const { wrapper: w } = await at('/log-streams', api)
  const create = w.get('a.bg-accent')
  expect(create.text()).toBe('Create log stream')
  expect(create.element.closest('.row')!.querySelector('h1')).not.toBeNull()
})

it('returns to the list after a create and reloads it once', async () => {
  const { wrapper: w, router, calls } = await at('/log-streams/new', api)
  const before = calls.filter(isList).length
  await w.get('#stream-name').setValue('New')
  await w.get('#httpEndpoint').setValue('https://sink.example.test')
  await w.get('[role=dialog] form').trigger('submit')
  await flushPromises()
  expect(calls.some((c) => c.method === 'POST')).toBe(true)
  expect(router.currentRoute.value.name).toBe('log-streams')
  expect(calls.filter(isList).length).toBe(before + 1)
})
