import { flushPromises, type VueWrapper } from '@vue/test-utils'
import { afterEach, describe, expect, it } from 'vitest'
import type { Component } from 'vue'
import { chooseStrategy, mountAt, routeNamed } from '../../../test/mount'
import type { Call, Reply } from '../../../test/services'

const apps = (c: Call): Reply => (new URL(c.url).pathname.endsWith('/clients') ? { status: 200, body: { clients: [], total: 0 } } : { status: 404 })
const wrappers: VueWrapper[] = []
afterEach(() => {
  wrappers.splice(0).forEach((w) => w.unmount())
  document.body.innerHTML = ''
})
async function open(path: string) {
  const r = await mountAt(routeNamed('enterprise-new')!.component as Component, '/t/acme' + path, apps)
  wrappers.push(r.wrapper)
  return r
}
// reka-ui renders the "nothing matches" row as a disabled option, so count only choosable ones.
const options = (w: VueWrapper) => w.findAll('[role=option]:not([aria-disabled=true])').map((o) => o.text())

describe('enterprise connection type typeahead', () => {
  it("gives the list's injected style the console's CSP nonce", async () => {
    // The console's style-src allows 'self' and a per-page nonce, published in
    // this meta tag; reka-ui's viewport adds a <style> element when the list opens.
    const meta = document.createElement('meta')
    meta.name = 'zeroauthy-preview-style-nonce'
    meta.content = 'test-nonce-1234'
    document.head.append(meta)
    try {
      const { wrapper: w } = await open('/enterprise/new')
      await w.get('input[role=combobox]').setValue('saml')
      await flushPromises()
      const styles = [...document.querySelectorAll('style')].filter((el) => el.closest('[role=listbox]') || el.textContent?.includes('reka'))
      expect(styles.length).toBeGreaterThan(0)
      for (const el of styles) expect(el.getAttribute('nonce')).toBe('test-nonce-1234')
    } finally {
      meta.remove()
    }
  })

  it('shows only the picker until a type is chosen', async () => {
    const { wrapper: w } = await open('/enterprise/new')
    expect(w.find('input[role=combobox]').exists()).toBe(true)
    expect(w.find('input[name=strategy]').exists()).toBe(false)
    expect(w.find('#social-name').exists()).toBe(false)
    expect(w.text()).toContain('Choose a connection type to configure it.')
    expect(w.find('button[type=submit]').exists()).toBe(false)
  })

  it('filters as the user types and reveals the fields once chosen', async () => {
    const { wrapper: w } = await open('/enterprise/new')
    await w.get('input[role=combobox]').setValue('saml')
    await flushPromises()
    expect(options(w)).toEqual(['Continue with SAML'])
    await w.get('[role=option]').trigger('click')
    await flushPromises()
    expect(w.find('#social-name').exists()).toBe(true)
    expect(w.find('#saml-source').exists()).toBe(true)
  })

  it('shows an empty row when nothing matches', async () => {
    const { wrapper: w } = await open('/enterprise/new')
    await w.get('input[role=combobox]').setValue('zzz')
    await flushPromises()
    expect(options(w)).toEqual([])
    expect(w.get('[role=option][aria-disabled=true]').text()).toBe('No matching connection type')
    expect(w.find('#social-name').exists()).toBe(false)
  })

  it('chooses with the keyboard', async () => {
    const { wrapper: w } = await open('/enterprise/new')
    const input = w.get('input[role=combobox]')
    const highlighted = () => w.findAll('[data-highlighted]').map((o) => o.attributes('data-strategy'))
    await input.trigger('focus')
    await flushPromises()
    expect(highlighted()).toEqual(['oidc'])
    await input.trigger('keydown', { key: 'ArrowDown' })
    await flushPromises()
    expect(highlighted()).toEqual(['okta'])
    await input.trigger('keydown', { key: 'Enter' })
    await flushPromises()
    expect(w.find('#okta-domain').exists()).toBe(true)
  })

  it('works through the shared test helper', async () => {
    const { wrapper: w } = await open('/enterprise/new')
    await chooseStrategy(w, 'okta')
    expect(w.find('#okta-domain').exists()).toBe(true)
  })

  it('social create shows only the picker until chosen and pins Custom OAuth 2', async () => {
    const r = await mountAt(routeNamed('social-new')!.component as Component, '/t/acme/social/new', apps)
    wrappers.push(r.wrapper)
    const w = r.wrapper
    expect(w.find('#social-name').exists()).toBe(false)
    expect(w.find('button[type=submit]').exists()).toBe(false)
    await w.get('input[role=combobox]').setValue('zzz')
    await flushPromises()
    expect(w.findAll('[role=option]').map(o => o.attributes('data-strategy'))).toEqual(['oauth2'])
    await w.get('input[role=combobox]').setValue('git')
    await flushPromises()
    expect(w.findAll('[role=option]').map(o => o.attributes('data-strategy'))).toEqual(['oauth2', 'github'])
    for (const option of w.findAll('[role=option]')) {
      expect(option.find('img').exists()).toBe(true)
      expect(option.text()).toMatch(/^Continue with /)
      expect(option.find('button').exists()).toBe(false)
      // The option is named by the text it shows (WCAG 2.5.3).
      expect(option.attributes('aria-label')).toBeUndefined()
      expect(option.find('[aria-hidden="true"]').exists()).toBe(false)
    }
    await chooseStrategy(w, 'github')
    expect(w.find('#social-name').exists()).toBe(true)
  })
})
