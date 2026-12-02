import { afterEach, expect, it } from 'vitest'
import { flushPromises, type VueWrapper } from '@vue/test-utils'
import type { Component } from 'vue'
import { mountAt, routeNamed } from '../../test/mount'
import type { Call, Reply } from '../../test/services'
import { storedOnly, previewSteps } from './shared'
const ok = (body: unknown): Reply => ({ status: 200, body })
const wrappers: VueWrapper[] = []
async function setup(name: string, path: string, handler: (c: Call) => Reply | Promise<Reply>) {
 const route = routeNamed(name); expect(route, name).toBeDefined()
 const r = await mountAt(route!.component as Component, '/t/acme' + path, handler); wrappers.push(r.wrapper); return r
}
afterEach(() => { wrappers.splice(0).forEach(w => w.unmount()); document.body.innerHTML = '' })
const form = { id: 'ap_1', name: 'Profile', created_at: '2026-11-28T00:00:00Z', updated_at: '2026-11-28T00:00:00Z', start: { next_node: 's1' }, ending: { resume_flow: true },
 nodes: [{ id: 's1', type: 'STEP', config: { components: [{ id: 'first', category: 'FIELD', type: 'TEXT', label: 'First name' }, { id: 'h', category: 'BLOCK', type: 'HTML', config: { content: '<b>Bold</b><script>x()</script>' } }, { id: 'card', category: 'FIELD', type: 'PAYMENT' }] } }] }

it('lists forms, flows and vault connections in their tabs, marking stored-only apps', async () => {
 const handler = (c: Call) => {
  const u = new URL(c.url)
  if(u.pathname.endsWith('/forms')) return ok([{ id: 'ap_1', name: 'Profile', created_at: 'x', updated_at: 'y' }])
  if(u.pathname.endsWith('/vault/connections')) return ok([{ id: 'ac_1', app_id: 'SLACK', name: 'Chat', ready: false, fingerprint: 'f', created_at: 'x', updated_at: 'y' }])
  return ok([{ id: 'af_1', name: 'Greet', created_at: 'x', updated_at: 'y' }])
 }
 const { wrapper: forms } = await setup('forms', '/forms', handler)
 expect(forms.text()).toContain('Profile')
 const { wrapper: flows } = await setup('forms', '/forms?tab=flows', handler)
 expect(flows.text()).toContain('Greet')
 const { wrapper: vault } = await setup('forms', '/forms?tab=vault', handler)
 expect(vault.text()).toContain('Chat'); expect(vault.text()).toContain('stored only')
})

it('edits a form as JSON and previews steps without interpreting HTML', async () => {
 const { wrapper: w, calls } = await setup('form-edit', '/forms/ap_1', c => c.method === 'GET' ? ok(form) : ok({ ...form, name: 'Renamed' }))
 const preview = w.get('[data-testid=form-preview]')
 expect(preview.text()).toContain('First name'); expect(preview.html()).not.toContain('<b>'); expect(preview.html()).not.toContain('<script'); expect(preview.text()).toContain('PAYMENT is stored')
 const text = w.get('#form-json').element as HTMLTextAreaElement
 const body = JSON.parse(text.value); delete body.ending
 await w.get('#form-json').setValue(JSON.stringify(body)); await w.get('#form-name').setValue('Renamed')
 await w.get('form[data-testid=form-form]').trigger('submit'); await flushPromises()
 const patch = calls.find(c => c.method === 'PATCH')!.body as Record<string, unknown>
 expect(patch.name).toBe('Renamed'); expect(patch.ending).toBeNull(); expect(patch.nodes).toBeDefined()
 await w.get('#form-json').setValue('{ not json'); await w.get('form[data-testid=form-form]').trigger('submit'); await flushPromises()
 expect(calls.filter(c => c.method === 'PATCH')).toHaveLength(1); expect(w.text()).toContain('not valid')
})

it('warns about stored-only flow actions and shows execution debug', async () => {
 const flow = { id: 'af_1', name: 'Greet', created_at: 'x', updated_at: 'y', actions: [{ id: 'cond', type: 'FLOW', action: 'BOOLEAN_CONDITION', params: { if: true, then: [{ id: 's', type: 'SLACK', action: 'POST_MESSAGE', params: {} }] } }] }
 const { wrapper: w, calls } = await setup('flow-edit', '/flows/af_1', c => {
  const u = new URL(c.url)
  if(u.pathname.endsWith('/executions')) return ok({ executions: [{ id: 'afe_1', trace_id: 't', status: 'failed', created_at: 'x', updated_at: 'y' }] })
  if(u.pathname.includes('/executions/')) return ok({ id: 'afe_1', trace_id: 't', status: 'failed', created_at: 'x', updated_at: 'y', debug: { error: 'integration not available' } })
  return ok(flow)
 })
 await flushPromises()
 expect(w.text()).toContain('SLACK POST_MESSAGE')
 const view = w.findAll('button').find(b => b.text() === 'View debug'); expect(view).toBeDefined(); await view!.trigger('click'); await flushPromises()
 expect(new URL(calls.at(-1)!.url).searchParams.get('hydrate')).toBe('debug'); expect(w.text()).toContain('integration not available')
})

it('keeps vault setups write-only', async () => {
 const conn = { id: 'ac_1', app_id: 'HTTP', name: 'API', ready: true, fingerprint: 'abc', created_at: 'x', updated_at: 'y' }
 const { wrapper: w, calls } = await setup('vault-edit', '/flows/vault/ac_1', c => c.method === 'GET' ? ok([conn]) : ok(conn))
 expect((w.get('#vault-setup').element as HTMLTextAreaElement).value).toBe(''); expect(w.text()).toContain('abc')
 await w.get('#vault-name').setValue('API 2'); await w.get('form[data-testid=vault-form]').trigger('submit'); await flushPromises()
 expect(calls.find(c => c.method === 'PATCH')!.body).toEqual({ name: 'API 2' })
 await w.get('#vault-setup').setValue('{"type":"BEARER","token":"t0k"}'); await w.get('form[data-testid=vault-form]').trigger('submit'); await flushPromises()
 expect(calls.filter(c => c.method === 'PATCH').at(-1)!.body).toEqual({ name: 'API 2', setup: { type: 'BEARER', token: 't0k' } })
 expect((w.get('#vault-setup').element as HTMLTextAreaElement).value).toBe('')
})

it('classifies actions and builds previews', () => {
 expect(storedOnly([{ type: 'HTTP', action: 'SEND_REQUEST' }, { type: 'AUTH0', action: 'MAKE_CALL' }])).toEqual(['AUTH0 MAKE_CALL'])
 expect(previewSteps({ nodes: [{ id: 'a', type: 'ROUTER' }, { id: 'b', type: 'STEP', config: { components: [] } }] }).map(s => s.id)).toEqual(['b'])
})
