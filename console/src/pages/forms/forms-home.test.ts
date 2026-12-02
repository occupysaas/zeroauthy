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

it('asks before an unsaved form edit is thrown away, and closes at once when nothing changed', async () => {
  const { wrapper: w, router } = await at('/forms/ap_1')
  document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }))
  await flushPromises()
  expect(router.currentRoute.value.name).toBe('forms')

  await router.push('/t/acme/forms/ap_1')
  await flushPromises()
  await w.get('#form-name').setValue('Changed')
  await w.get('.dialog.full .dialog-close').trigger('click')
  await flushPromises()
  expect(router.currentRoute.value.name).toBe('form-edit')
  const confirm = w.findAll('[role=dialog]').find((d) => d.text().includes('Discard unsaved changes?'))!
  expect(confirm).toBeDefined()
  await confirm.findAll('button').find((b) => b.text() === 'Cancel')!.trigger('click')
  await flushPromises()
  expect(router.currentRoute.value.name).toBe('form-edit')
  expect((w.get('#form-name').element as HTMLInputElement).value).toBe('Changed')

  await w.get('.dialog.full .dialog-close').trigger('click')
  await flushPromises()
  const again = w.findAll('[role=dialog]').find((d) => d.text().includes('Discard unsaved changes?'))!
  await again.get('button[type=submit]').trigger('click')
  await flushPromises()
  expect(router.currentRoute.value.name).toBe('forms')
})

it('asks before an unsaved flow edit is thrown away', async () => {
  const { wrapper: w, router } = await at('/flows/af_1')
  await w.get('#flow-name').setValue('Changed')
  await w.get('[role=dialog] .dialog-close').trigger('click')
  await flushPromises()
  expect(router.currentRoute.value.name).toBe('flow-edit')
  expect(w.text()).toContain('Discard unsaved changes?')
})
