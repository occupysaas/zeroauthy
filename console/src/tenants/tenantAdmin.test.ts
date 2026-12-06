import { afterEach, describe, expect, it } from 'vitest'
import { flushPromises, type VueWrapper } from '@vue/test-utils'
import { mountAt } from '../test/mount'
import Home from '../pages/Home.vue'
import TenantSettings from '../pages/settings/TenantSettings.vue'
import CreateTenantDialog from '../layout/CreateTenantDialog.vue'
import { defineComponent, h, ref } from 'vue'
import type { Call } from '../test/services'

const wrappers: VueWrapper[] = []
afterEach(() => { wrappers.splice(0).forEach((w) => w.unmount()); document.body.innerHTML = '' })

const statusBody = {
  cname_target: 'admin.example.test',
  hosting_managed: false,
  domains: [
    { domain: 'acme.example.test', ok: true, implicit: true },
    { domain: 'login.acme.test', ok: true, implicit: false },
    { domain: 'broken.acme.test', ok: false, reason: 'dns', implicit: false },
  ],
}

function api(extra?: (c: Call) => { status: number; body?: unknown } | undefined) {
  return (c: Call) => {
    const r = extra?.(c)
    if (r) return r
    if (c.url.includes('/domains/status')) return { status: 200, body: statusBody }
    return { status: 200, body: [] }
  }
}

describe('Home', () => {
  it('shows each domain with a check or an X and the CNAME tip', async () => {
    const { wrapper } = await mountAt(Home, '/t/acme', api(), { domains: ['login.acme.test', 'broken.acme.test'] })
    wrappers.push(wrapper); await flushPromises()
    const domains = wrapper.get('[data-testid=home-domains]')
    expect(domains.text()).toContain('broken.acme.test')
    expect(domains.findAll('[data-testid=domain-ok]')).toHaveLength(2)
    const broken = domains.get('[data-testid=domain-broken]')
    expect(broken.attributes('aria-label')).toBe('broken.acme.test is not set up: the name does not resolve')
    await broken.trigger('focus')
    await new Promise((r) => setTimeout(r, 150)); await flushPromises()
    expect(document.body.querySelector('[data-testid=domain-tip]')?.textContent).toContain('Add a CNAME record for broken.acme.test pointing to admin.example.test.')
    expect(wrapper.find('[data-testid=admin-banner]').exists()).toBe(false)
  })

  it('says the hosting provider attaches domains when it does', async () => {
    const hostingTip = 'Your hosting provider attaches new domains within a few minutes after the CNAME record is in place.'
    for (const managed of [true, false]) {
      const body = { ...statusBody, cname_target: 'cust.authrizer.com', hosting_managed: managed }
      const { wrapper } = await mountAt(Home, '/t/acme', api((c) => c.url.includes('/domains/status') ? { status: 200, body } : undefined), { domains: ['login.acme.test', 'broken.acme.test'] })
      wrappers.push(wrapper); await flushPromises()
      await wrapper.get('[data-testid=home-domains] [data-testid=domain-broken]').trigger('focus')
      await new Promise((r) => setTimeout(r, 150)); await flushPromises()
      const tip = document.body.querySelector('[data-testid=domain-tip]')?.textContent ?? ''
      expect(tip).toContain('Add a CNAME record for broken.acme.test pointing to cust.authrizer.com.')
      if (managed) expect(tip).toContain(hostingTip)
      else expect(tip).not.toContain(hostingTip)
      wrappers.splice(0).forEach((w) => w.unmount()); document.body.innerHTML = ''
    }
  })

  it('names the Admin tenant and explains it', async () => {
    const { wrapper } = await mountAt(Home, '/t/system', api())
    wrappers.push(wrapper); await flushPromises()
    expect(wrapper.get('h1').text()).toBe('Admin Tenant')
    expect(wrapper.get('[data-testid=admin-banner]').text()).toContain('cannot be deleted')
  })

  it('checks again without the cache while a domain is broken', async () => {
    const { wrapper, calls } = await mountAt(Home, '/t/acme', api())
    wrappers.push(wrapper); await flushPromises()
    const again = wrapper.findAll('button').find((b) => b.text() === 'Check domain connection status')!
    await again.trigger('click'); await flushPromises()
    expect(calls.filter((c) => c.url.includes('/domains/status')).map((c) => new URL(c.url).search)).toEqual(['', '?refresh=true'])
  })

  it('offers no status check when every domain works', async () => {
    const working = { ...statusBody, domains: statusBody.domains.filter((d) => d.ok) }
    const { wrapper } = await mountAt(Home, '/t/acme', api((c) => (c.url.includes('/domains/status') ? { status: 200, body: working } : undefined)), { domains: ['login.acme.test'] })
    wrappers.push(wrapper); await flushPromises()
    expect(wrapper.findAll('[data-testid=domain-ok]')).toHaveLength(2)
    expect(wrapper.text()).not.toContain('Check domain connection status')
  })
})

describe('Settings', () => {
  async function openTab(wrapper: VueWrapper, name: string) {
    const tab = wrapper.findAll('[role=tab]').find((t) => t.text() === name)!
    await tab.trigger('mousedown', { button: 0 }); await tab.trigger('focus'); await flushPromises()
  }

  it('hides the Domains tab and Danger zone on the Admin tenant', async () => {
    const { wrapper } = await mountAt(TenantSettings, '/t/system/settings', api())
    wrappers.push(wrapper); await flushPromises()
    expect(wrapper.findAll('[role=tab]').map((t) => t.text())).not.toContain('Domains')
    expect(wrapper.text()).not.toContain('Danger zone')
    expect(wrapper.text()).toContain('cannot be deleted')
  })

  it('deletes a tenant only after its name is typed', async () => {
    const { wrapper, calls, router } = await mountAt(TenantSettings, '/t/acme/settings', api((c) => (c.method === 'DELETE' ? { status: 204 } : undefined)))
    wrappers.push(wrapper); await flushPromises()
    expect(wrapper.text()).toContain('Danger zone')
    await wrapper.findAll('button').find((b) => b.text() === 'Delete tenant')!.trigger('click'); await flushPromises()
    const input = document.body.querySelector<HTMLInputElement>('#delete-tenant-name')!
    const submit = () => [...document.body.querySelectorAll<HTMLButtonElement>('[role=dialog] button[type=submit]')][0]
    input.value = 'acm'; input.dispatchEvent(new Event('input')); await flushPromises()
    expect(submit().disabled).toBe(true)
    input.value = 'acme'; input.dispatchEvent(new Event('input')); await flushPromises()
    expect(submit().disabled).toBe(false)
    submit().click(); await flushPromises()
    const del = calls.find((c) => c.method === 'DELETE')!
    expect(new URL(del.url).pathname + new URL(del.url).search).toBe('/api/system/tenants/acme?confirm=acme')
    expect(router.currentRoute.value.params.tenant).toBe('system')
  })

  it('warns before removing a working domain', async () => {
    const { wrapper, calls } = await mountAt(TenantSettings, '/t/acme/settings', api((c) => (c.method === 'PATCH' ? { status: 200, body: { ...c.body as object, name: 'acme' } } : undefined)), { domains: ['login.acme.test', 'broken.acme.test'] })
    wrappers.push(wrapper); await flushPromises()
    await openTab(wrapper, 'Domains')
    const remove = wrapper.findAll('button').find((b) => b.attributes('aria-label') === 'Remove login.acme.test')!
    await remove.trigger('click'); await flushPromises()
    await wrapper.findAll('button').find((b) => b.text() === 'Save changes')!.trigger('click'); await flushPromises()
    const dialog = document.body.querySelector('[role=alertdialog], [role=dialog]')
    expect(dialog?.textContent).toContain('login.acme.test works now')
    expect(calls.some((c) => c.method === 'PATCH')).toBe(false)
    const confirm = [...document.body.querySelectorAll<HTMLButtonElement>('button')].find((b) => b.textContent?.trim() === 'Remove and save')!
    confirm.click(); await flushPromises(); await new Promise((r) => setTimeout(r, 50)); await flushPromises()
    expect(calls.find((c) => c.method === 'PATCH')?.body).toEqual({ domains: ['broken.acme.test'] })
  })

  it('shows the built-in domain as fixed and refuses another tenant’s domain inline', async () => {
    const { wrapper } = await mountAt(TenantSettings, '/t/acme/settings', api(), { domains: ['login.acme.test'] })
    wrappers.push(wrapper); await flushPromises()
    await openTab(wrapper, 'Domains')
    expect((wrapper.get('#settings-domain-implicit').element as HTMLInputElement).readOnly).toBe(true)
    const row = wrapper.get('#settings-domain-0')
    await row.setValue('system.example.test')
    expect(wrapper.text()).toContain('system.example.test is already used by tenant system.')
    expect(wrapper.findAll('button').find((b) => b.text() === 'Save changes')!.attributes('disabled')).toBeDefined()
  })

  it('keeps each domain’s status and − on its row, and offers the check only for a broken domain', async () => {
    const { wrapper } = await mountAt(TenantSettings, '/t/acme/settings', api(), { domains: ['login.acme.test', 'broken.acme.test'] })
    wrappers.push(wrapper); await flushPromises()
    await openTab(wrapper, 'Domains')
    const line = wrapper.get('#settings-domain-1').element.parentElement!
    expect(line.querySelector('[data-testid=domain-broken]')).not.toBeNull()
    expect(line.querySelector('button[aria-label="Remove broken.acme.test"]')).not.toBeNull()
    expect(wrapper.findAll('button').filter((b) => b.text() === 'Check domain connection status')).toHaveLength(1)
  })
})

describe('Create tenant', () => {
  it('takes domains one per row with + and −', async () => {
    const Host = defineComponent({ setup: () => () => h(CreateTenantDialog, { open: ref(true).value, 'onUpdate:open': () => undefined }) })
    const { wrapper, calls } = await mountAt(Host, '/t/acme', api((c) => (c.method === 'POST' ? { status: 201, body: { name: 'globex', domains: ['a.globex.test', 'b.globex.test'] } } : undefined)))
    wrappers.push(wrapper); await flushPromises()
    const q = <T extends Element>(s: string) => document.body.querySelector<T>(s)!
    const name = q<HTMLInputElement>('#tenant-name')
    name.value = 'globex'; name.dispatchEvent(new Event('input')); await flushPromises()
    expect(q<HTMLInputElement>('#tenant-domain-0').placeholder).toMatch(/^globex\./)
    // The first domain is required and has no − button.
    const submit = () => [...document.body.querySelectorAll<HTMLButtonElement>('button[type=submit]')][0]
    expect(q<HTMLInputElement>('#tenant-domain-0').required).toBe(true)
    expect(submit().disabled).toBe(true)
    expect(document.body.querySelector('button[aria-label^=Remove]')).toBeNull()
    const add = [...document.body.querySelectorAll<HTMLButtonElement>('button')].find((b) => b.getAttribute('aria-label') === 'Add domain')!
    add.click(); await flushPromises(); add.click(); await flushPromises()
    expect(document.body.querySelectorAll('[id^=tenant-domain-]:not([id$=error])')).toHaveLength(3)
    for (const [i, v] of ['a.globex.test', 'B.globex.test', 'acme.example.test'].entries()) {
      const el = q<HTMLInputElement>('#tenant-domain-' + i); el.value = v; el.dispatchEvent(new Event('input'))
    }
    await flushPromises()
    expect(document.body.textContent).toContain('acme.example.test is already used by tenant acme.')
    ;[...document.body.querySelectorAll<HTMLButtonElement>('button')].find((b) => b.getAttribute('aria-label') === 'Remove acme.example.test')!.click()
    await flushPromises()
    expect(document.body.querySelector('button[aria-label="Remove a.globex.test"]')).toBeNull()
    submit().click(); await flushPromises()
    expect(calls.find((c) => c.method === 'POST')?.body).toEqual({ name: 'globex', domains: ['a.globex.test', 'b.globex.test'] })
  })
})
