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
const sid = 'est_1234567890123456789012'
const stream = { id: sid, name: 'Changes', status: 'disabled', subscriptions: [{ event_type: 'user.created' }], destination: { type: 'webhook', configuration: { webhook_endpoint: 'https://hook.example.test', webhook_authorization: { method: 'bearer' } } } }
const isList = (c: Call) => c.method === 'GET' && new URL(c.url).pathname === '/api/v2/event-streams'
const api = (c: Call) => (new URL(c.url).pathname.endsWith('/' + sid) ? ok(stream) : isList(c) ? ok({ eventStreams: [stream] }) : new URL(c.url).pathname.endsWith('/deliveries') ? ok({ deliveries: [] }) : ok([]))
async function at(name: string, path: string) {
  const r = await mountAt(routeNamed(name)!.component as Component, '/t/acme' + path, api)
  wrappers.push(r.wrapper)
  await flushPromises()
  return r
}

it('opens create as a wide modal over the list', async () => {
  const { wrapper: w } = await at('event-streams', '/event-streams/new')
  expect(w.get('h1').text()).toBe('Event streams')
  expect(w.get('.dialog.wide h2').text()).toBe('Create event stream')
  expect(w.find('[role=dialog] #event-name').exists()).toBe(true)
})

it('opens a deep-linked edit as a modal over the list', async () => {
  const { wrapper: w } = await at('event-streams', '/event-streams/' + sid)
  expect(w.get('h1').text()).toBe('Event streams')
  expect((w.get('[role=dialog] #event-name').element as HTMLInputElement).value).toBe('Changes')
})

it('puts a standard create button in the title row', async () => {
  const { wrapper: w } = await at('event-streams', '/event-streams')
  const create = w.get('a.bg-accent')
  expect(create.text()).toBe('Create event stream')
  expect(create.element.closest('.row')!.querySelector('h1')).not.toBeNull()
})

it('reloads the list once when the modal closes, not when it opens', async () => {
  const { router, calls } = await at('event-streams', '/event-streams')
  expect(calls.filter(isList)).toHaveLength(1)
  await router.push('/t/acme/event-streams/' + sid)
  await flushPromises()
  expect(calls.filter(isList)).toHaveLength(1)
  await router.push('/t/acme/event-streams')
  await flushPromises()
  expect(calls.filter(isList)).toHaveLength(2)
})

it('keeps deliveries a page of its own', async () => {
  const { wrapper: w } = await at('event-deliveries', `/event-streams/${sid}/deliveries`)
  expect(w.find('[role=dialog]').exists()).toBe(false)
})
