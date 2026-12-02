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
const form = { id: 'ap_1', name: 'Profile', created_at: '2026-11-28T00:00:00Z', updated_at: '2026-11-28T00:00:00Z', nodes: [] }
const flow = { id: 'af_1', name: 'Enrich', created_at: '2026-11-28T00:00:00Z', updated_at: '2026-11-28T00:00:00Z', actions: [] }
const vault = { id: 'ac_1', name: 'Slack', app_id: 'SLACK', ready: true, fingerprint: 'fp', created_at: '2026-11-28T00:00:00Z', updated_at: '2026-11-28T00:00:00Z' }
function api(c: Call): Reply {
  const p = new URL(c.url).pathname
  if (p.endsWith('/forms/ap_1')) return ok(form)
  if (p.endsWith('/flows/af_1')) return ok(flow)
  if (p.endsWith('/vault/connections/ac_1')) return ok(vault)
  if (p.endsWith('/forms')) return ok([form])
  if (p.endsWith('/flows')) return ok([flow])
  if (p.endsWith('/vault/connections')) return ok([vault])
  if (p.endsWith('/executions')) return ok({ executions: [] })
  return ok([])
}
const home = routeNamed('forms')!.component as Component
async function at(path: string) {
  const r = await mountAt(home, '/t/acme' + path, api)
  wrappers.push(r.wrapper)
  await flushPromises()
  return r
}

it('shows three tabs and three create buttons in the title row', async () => {
  const { wrapper: w } = await at('/forms')
  expect(w.findAll('[role=tab]').map((t) => t.text())).toEqual(['Forms', 'Flows', 'Vault connections'])
  const creates = w.findAll('a.bg-accent')
  expect(creates.map((a) => a.text())).toEqual(['Create form', 'Create flow', 'Create vault connection'])
  for (const a of creates) expect(a.element.closest('.row')!.querySelector('h1')).not.toBeNull()
})

it('selects the tab named in the query and records a tab change', async () => {
  const { wrapper: w, router } = await at('/forms?tab=flows')
  expect(w.get('[role=tab][aria-selected=true]').text()).toBe('Flows')
  await w.findAll('[role=tab]').find((t) => t.text() === 'Vault connections')!.trigger('mousedown', { button: 0 })
  await flushPromises()
  expect(router.currentRoute.value.query.tab).toBe('vault')
})

it('opens a form full-size over the list', async () => {
  const { wrapper: w } = await at('/forms/ap_1')
  expect(w.get('h1').text()).toBe('Forms')
  expect(w.find('.dialog.full').exists()).toBe(true)
})

it('keeps flow and vault URLs, as modals over the list', async () => {
  for (const path of ['/flows/af_1', '/flows/vault/ac_1']) {
    const { wrapper: w } = await at(path)
    expect(w.get('h1').text()).toBe('Forms')
    expect(w.find('[role=dialog]').exists()).toBe(true)
    w.unmount()
    wrappers.pop()
    document.body.innerHTML = ''
  }
})

it('returns to the tab a modal came from', async () => {
  const { wrapper: w, router } = await at('/flows/af_1')
  await w.get('[role=dialog] .dialog-close').trigger('click')
  await flushPromises()
  expect(router.currentRoute.value.name).toBe('forms')
  expect(router.currentRoute.value.query.tab).toBe('flows')
})
