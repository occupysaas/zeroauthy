import { afterEach, expect, it } from 'vitest'
import { flushPromises, type VueWrapper } from '@vue/test-utils'
import type { Component } from 'vue'
import { routes } from '../../router'
import { mountAt } from '../../test/mount'
import type { Call, Reply } from '../../test/services'
const ok = (body: unknown, status = 200): Reply => ({ status, body })
const wrappers: VueWrapper[] = []
async function setup(handler: (c: Call) => Reply | Promise<Reply>) {
 const route = routes.find(r => r.name === 'encryption-keys'); expect(route).toBeDefined()
 const r = await mountAt(route!.component as Component, '/t/acme/encryption-keys', handler); wrappers.push(r.wrapper); return r
}
afterEach(() => { wrappers.splice(0).forEach(w => w.unmount()); document.body.innerHTML = '' })
const root = { kid: 'a1b2c3d4e5f60718', type: 'environment-root-key', state: 'active', parent_kid: null }
const tmk = { kid: 'tmk1', type: 'tenant-master-key', state: 'active', parent_kid: 'a1b2c3d4e5f60718' }
const pending = { kid: 'cust1', type: 'customer-provided-root-key', state: 'pre-activation', parent_kid: null }
const path = (c: Call) => new URL(c.url).pathname

it('shows the hierarchy and rekeys after confirmation', async () => {
 const { wrapper: w, calls } = await setup(c => c.method === 'POST' ? ok(undefined, 204) : ok({ keys: [tmk, root], start: 0, limit: 100, total: 2 }))
 await flushPromises()
 const rows = w.findAll('tbody tr').map(r => r.text())
 expect(rows).toHaveLength(2); expect(rows.join()).toContain('tenant-master-key'); expect(rows.join()).toContain('a1b2c3d4e5f60718')
 await w.get('[data-testid=rekey]').trigger('click'); await flushPromises()
 expect(calls.filter(c => c.method === 'POST')).toHaveLength(0) // nothing before the confirmation
 const form = document.body.querySelector<HTMLFormElement>('[role=dialog] form')!
 expect(form.textContent).toContain('Rekey'); form.requestSubmit(); await flushPromises()
 expect(calls.some(c => c.method === 'POST' && path(c) === '/api/v2/keys/encryption/rekey')).toBe(true)
})

it('imports a customer key: create, download the wrapping key, then send the wrapped key', async () => {
 let created = false
 const { wrapper: w, calls } = await setup(c => {
  if (c.method === 'POST' && path(c) === '/api/v2/keys/encryption') { created = true; return ok(pending, 201) }
  if (c.method === 'POST' && path(c).endsWith('/wrapping-key')) return ok({ public_key: '-----BEGIN PUBLIC KEY-----\nMIIB\n-----END PUBLIC KEY-----\n', algorithm: 'CKM_RSA_AES_KEY_WRAP' }, 201)
  if (c.method === 'POST' && path(c) === '/api/v2/keys/encryption/cust1') return ok({ ...pending, state: 'active' }, 201)
  return ok({ keys: created ? [tmk, pending] : [tmk], start: 0, limit: 100, total: 1 })
 })
 await flushPromises()
 await w.get('[data-testid=import-start]').trigger('click'); await flushPromises()
 expect(w.get('[data-testid=wrapping-key]').text()).toContain('BEGIN PUBLIC KEY'); expect(w.text()).toContain('CKM_RSA_AES_KEY_WRAP')
 await w.get('#wrapped-key').setValue('not base64!'); await w.get('form[data-testid=import-form]').trigger('submit'); await flushPromises()
 expect(calls.filter(c => path(c) === '/api/v2/keys/encryption/cust1')).toHaveLength(0); expect(w.text()).toContain('base64')
 await w.get('#wrapped-key').setValue(' QUJD\nREVG '); await w.get('form[data-testid=import-form]').trigger('submit'); await flushPromises()
 const post = calls.find(c => path(c) === '/api/v2/keys/encryption/cust1')!
 expect(post.body).toEqual({ wrapped_key: 'QUJDREVG' })
})

it('says when the storage provider lacks the key hierarchy', async () => {
 const { wrapper: w } = await setup(() => ok({ statusCode: 501, error: 'Not Implemented', message: 'x' }, 501))
 await flushPromises()
 expect(w.text()).toContain('does not support'); expect(w.find('[data-testid=rekey]').exists()).toBe(false)
})
