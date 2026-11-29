import { afterEach, expect, it } from 'vitest'
import { flushPromises, type VueWrapper } from '@vue/test-utils'
import type { Component } from 'vue'
import { routes } from '../../router'
import { mountAt } from '../../test/mount'
import type { Call, Reply } from '../../test/services'
const ok = (body: unknown, status = 200): Reply => ({ status, body })
const wrappers: VueWrapper[] = []
async function setup(name: string, path: string, handler: (c: Call) => Reply | Promise<Reply>) {
 const route = routes.find(r => r.name === name); expect(route, name).toBeDefined()
 const r = await mountAt(route!.component as Component, '/t/acme' + path, handler); wrappers.push(r.wrapper); return r
}
afterEach(() => { wrappers.splice(0).forEach(w => w.unmount()); document.body.innerHTML = '' })
const office = { id: 'a1', description: 'Office', active: true, priority: 5, rule: { action: { allow: true }, scope: 'tenant', match: { ipv4_cidrs: ['198.51.100.0/24'] } } }
const geo = { id: 'a2', description: 'No France', active: true, priority: 9, rule: { action: { block: true }, scope: 'tenant', match: { geo_country_codes: ['FR'] } } }
const all = { id: 'a3', description: 'Everyone else', active: true, priority: 20, rule: { action: { block: true }, scope: 'tenant', match_all: true } }

it('lists ACLs by priority, flags signals that never match and tests a request locally', async () => {
 const { wrapper: w, calls } = await setup('network-acls', '/network-acls', () => ok([all, geo, office]))
 await flushPromises()
 const rows = w.findAll('tbody tr').map(r => r.text())
 expect(rows[0]).toContain('Office'); expect(rows[2]).toContain('Everyone else')
 expect(w.get('[data-testid=never-matches]').text()).toContain('geo_country_codes')
 await w.get('#acl-ip').setValue('198.51.100.7'); await w.get('[data-testid=acl-test] form').trigger('submit')
 expect(w.get('[data-testid=acl-outcome]').text()).toContain('a1'); expect(w.get('[data-testid=acl-outcome]').text()).toContain('allow')
 await w.get('#acl-ip').setValue('192.0.2.1'); await w.get('[data-testid=acl-test] form').trigger('submit')
 expect(w.get('[data-testid=acl-outcome]').text()).toContain('a3')
 expect(calls.every(c => c.method === 'GET')).toBe(true) // the test panel never calls the server
})

it('says when the storage provider lacks network ACLs', async () => {
 const { wrapper: w } = await setup('network-acls', '/network-acls', () => ok({ statusCode: 501, error: 'Not Implemented', message: 'x' }, 501))
 await flushPromises()
 expect(w.text()).toContain('does not support network ACLs'); expect(w.text()).not.toContain('Create ACL')
})

it('creates an ACL from the JSON editor and refuses invalid JSON', async () => {
 const { wrapper: w, calls } = await setup('network-acl-new', '/network-acls/new', c => c.method === 'POST' ? ok({ ...office, id: 'new1' }, 201) : ok(office))
 await w.get('#acl-description').setValue('Office'); await w.get('#acl-priority').setValue('5')
 await w.get('#acl-rule').setValue('{ nope'); await w.get('form[data-testid=acl-form]').trigger('submit'); await flushPromises()
 expect(calls.filter(c => c.method === 'POST')).toHaveLength(0); expect(w.text()).toContain('not valid JSON')
 await w.get('#acl-rule').setValue(JSON.stringify(office.rule)); await w.get('form[data-testid=acl-form]').trigger('submit'); await flushPromises()
 const post = calls.find(c => c.method === 'POST')!
 expect(post.body).toEqual({ description: 'Office', active: true, priority: 5, rule: office.rule })
})

it('replaces an existing ACL with PUT and shows the never-matches warning', async () => {
 const { wrapper: w, calls } = await setup('network-acl-edit', '/network-acls/a2', () => ok(geo))
 await flushPromises()
 expect(w.get('[data-testid=never-matches]').text()).toContain('geo_country_codes')
 await w.get('#acl-description').setValue('No France at all'); await w.get('form[data-testid=acl-form]').trigger('submit'); await flushPromises()
 const put = calls.find(c => c.method === 'PUT')!
 expect(new URL(put.url).pathname).toBe('/api/v2/network-acls/a2'); expect((put.body as { description: string }).description).toBe('No France at all')
})
