import { flushPromises, mount } from '@vue/test-utils'
import { beforeEach, describe, expect, it } from 'vitest'
import { servicesKey } from '../context'
import { useTenantsStore } from '../stores/tenants'
import { fakeServices, memoryRouter, tenant } from '../test/services'
import Shell from './Shell.vue'

async function mountShell(path: string) {
  const { services, pinia, i18n } = fakeServices((c) =>
    c.url.endsWith('/api/console/tenants') ? { status: 200, body: [tenant('acme'), tenant('system', { reserved: true })] } : { status: 404 },
  )
  await useTenantsStore().load(services.api)
  const router = memoryRouter()
  await router.push(path)
  const wrapper = mount(Shell, { attachTo: document.body, global: { plugins: [router, pinia, i18n], provide: { [servicesKey as symbol]: services } } })
  await flushPromises()
  return { wrapper, router }
}

const nav = 'nav[aria-label="Sections"]'

// Link texts without the Planned tag: the label is the link's first span.
async function sidebar(path: string): Promise<{ links: string[]; groups: string[] }> {
  const { wrapper } = await mountShell(path)
  const links = wrapper.findAll(`${nav} a:not([target])`).map((a) => a.get('span').text())
  const groups = wrapper.findAll(`${nav} h2`).map((h) => h.text())
  wrapper.unmount()
  return { links, groups }
}

const common = ['Home', 'Applications', 'APIs', 'Database', 'Passwordless', 'Social', 'Enterprise', 'Self-service SSO', 'Users', 'Roles', 'Groups', 'Organizations', 'Attack protection', 'Multi-factor auth', 'Network ACLs', 'Encryption keys', 'Actions', 'Forms', 'Universal Login', 'Phone templates', 'Email templates', 'Custom domains', 'Logs', 'Log streams', 'Event streams', 'Actions logs', 'Tenant settings', 'Email provider', 'Phone provider']
const groups = ['Applications', 'Authentication', 'User management', 'Security', 'Actions', 'Branding', 'Monitoring', 'Settings']

describe('Shell sidebar', () => {
  it('lists Operators only on the system tenant', async () => {
    expect((await sidebar('/t/acme/')).links).toEqual(common)
    expect((await sidebar('/t/system/')).links).toEqual([...common, 'Operators'])
  })

  it('groups the sections under headings', async () => {
    expect((await sidebar('/t/acme/')).groups).toEqual(groups)
    expect((await sidebar('/t/system/')).groups).toEqual([...groups, 'System'])
  })

  it('tags planned sections and not live ones', async () => {
    const { wrapper } = await mountShell('/t/acme/')
    const link = (name: string) => wrapper.findAll(`${nav} a:not([target])`).find((a) => a.get('span').text() === name)!
    expect(link('Social').text()).not.toContain('Planned') // shipped in Plan 24
    expect(link('Enterprise').text()).not.toContain('Planned')
    expect(link('Users').text()).not.toContain('Planned')
    expect(link('Roles').text()).not.toContain('Planned')
    expect(link('Applications').text()).not.toContain('Planned')
    wrapper.unmount()
  })
})

describe('Shell current section', () => {
  it('keeps the section marked while its create or edit modal is open', async () => {
    const { wrapper, router } = await mountShell('/t/acme/users')
    const marked = () => wrapper.findAll(`${nav} a.border-accent`).map((a) => a.get('span').text())
    expect(marked()).toEqual(['Users'])
    await router.push('/t/acme/users/auth0|abc')
    expect(marked()).toEqual(['Users'])
    await router.push('/t/acme/organizations/new')
    expect(marked()).toEqual(['Organizations'])
    await router.push('/t/acme/')
    expect(marked()).toEqual(['Home'])
    wrapper.unmount()
  })
})

describe('Shell tenant switching', () => {
  it('shows Operators only while on the system tenant, without a remount', async () => {
    const { wrapper, router } = await mountShell('/t/acme/')
    const labels = () => wrapper.findAll(`${nav} a:not([target])`).map((a) => a.get('span').text())
    expect(labels()).not.toContain('Operators')
    await router.push('/t/system/')
    await flushPromises()
    expect(labels()).toContain('Operators')
    await router.push('/t/acme/')
    await flushPromises()
    expect(labels()).not.toContain('Operators')
    wrapper.unmount()
  })
})

describe('Shell menu drawer', () => {
  it('carries the Docs and Source links for narrow screens', async () => {
    const { wrapper } = await mountShell('/t/acme/')
    expect(wrapper.findAll(`${nav} a[target]`).map((a) => a.text())).toEqual(['Docs', 'Source'])
    wrapper.unmount()
  })


  it('toggles, closes on Escape returning focus, and closes on navigation', async () => {
    const { wrapper, router } = await mountShell('/t/acme/')
    const button = wrapper.get('button[aria-label="Menu"]')
    expect(button.text()).toBe('☰')
    expect(button.attributes('aria-expanded')).toBe('false')

    await button.trigger('click')
    await flushPromises()
    expect(button.attributes('aria-expanded')).toBe('true')
    expect(wrapper.get('dialog[open] nav').element).toBe(wrapper.get(nav).element)
    expect(document.activeElement).toBe(wrapper.get(`${nav} a`).element)

    document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }))
    await flushPromises()
    expect(button.attributes('aria-expanded')).toBe('false')
    expect(document.activeElement).toBe(button.element)

    await button.trigger('click')
    await flushPromises()
    const handled = new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true })
    handled.preventDefault()
    document.dispatchEvent(handled)
    await flushPromises()
    expect(button.attributes('aria-expanded')).toBe('true')

    // Choosing a page closes the drawer and focus moves to the new page's
    // heading, so the page is announced.
    await router.push('/t/acme/applications')
    await flushPromises()
    await new Promise((r) => requestAnimationFrame(r))
    expect(button.attributes('aria-expanded')).toBe('false')
    expect(document.activeElement?.tagName).toBe('H1')
    wrapper.unmount()
  })
})

describe('Shell collapsible groups', () => {
  beforeEach(() => window.localStorage.clear())
  const groupButton = (w: Awaited<ReturnType<typeof mountShell>>['wrapper'], name: string) => w.findAll(`${nav} h2 button`).find((b) => b.text() === name)!

  it('group headings are accent buttons, collapsed by default', async () => {
    const { wrapper } = await mountShell('/t/acme/')
    const buttons = wrapper.findAll(`${nav} h2 button`)
    expect(buttons.map((b) => b.text())).toEqual(groups)
    for (const b of buttons) {
      expect(b.classes()).toContain('text-accent')
      expect(b.classes()).toContain('font-bold')
      expect(b.attributes('aria-expanded')).toBe('false')
      expect(wrapper.get('#' + b.attributes('aria-controls')).isVisible()).toBe(false)
    }
    wrapper.unmount()
  })

  it('expanding one group leaves the others collapsed, and is remembered', async () => {
    const { wrapper } = await mountShell('/t/acme/')
    const security = groupButton(wrapper, 'Security')
    await security.trigger('click')
    expect(security.attributes('aria-expanded')).toBe('true')
    expect(wrapper.get('#' + security.attributes('aria-controls')).isVisible()).toBe(true)
    expect(groupButton(wrapper, 'Monitoring').attributes('aria-expanded')).toBe('false')
    expect(JSON.parse(window.localStorage.getItem('zeroauthy.console.navGroupsOpen')!)).toEqual(['navGroup.security'])
    wrapper.unmount()
    const again = await mountShell('/t/acme/')
    expect(groupButton(again.wrapper, 'Security').attributes('aria-expanded')).toBe('true')
    await groupButton(again.wrapper, 'Security').trigger('click')
    expect(groupButton(again.wrapper, 'Security').attributes('aria-expanded')).toBe('false')
    expect(window.localStorage.getItem('zeroauthy.console.navGroupsOpen')).toBeNull()
    again.wrapper.unmount()
  })

  it('switches groups and lets the current group collapse', async () => {
    const { wrapper } = await mountShell('/t/acme/network-acls')
    const security = groupButton(wrapper, 'Security')
    const monitoring = groupButton(wrapper, 'Monitoring')
    await security.trigger('click')
    expect(security.attributes('aria-expanded')).toBe('false')
    await security.trigger('click')
    await monitoring.trigger('click')
    expect(security.attributes('aria-expanded')).toBe('false')
    expect(monitoring.attributes('aria-expanded')).toBe('true')
    expect(wrapper.findAll(`${nav} h2 button[aria-expanded="true"]`)).toHaveLength(1)
    wrapper.unmount()
  })

  it('ignores the old collapsed-groups preference', async () => {
    window.localStorage.setItem('zeroauthy.console.navGroups', JSON.stringify(['navGroup.security']))
    const { wrapper } = await mountShell('/t/acme/')
    expect(groupButton(wrapper, 'Monitoring').attributes('aria-expanded')).toBe('false')
    wrapper.unmount()
  })

  it("keeps the current page's group open", async () => {
    const { wrapper } = await mountShell('/t/acme/network-acls')
    expect(groupButton(wrapper, 'Security').attributes('aria-expanded')).toBe('true')
    const acl = wrapper.findAll(`${nav} a`).find((a) => a.text().startsWith('Network ACLs'))!
    expect(acl.isVisible()).toBe(true)
    expect(groupButton(wrapper, 'Monitoring').attributes('aria-expanded')).toBe('false')
    wrapper.unmount()
  })

  it('draws the close-sidebar button as a left arrow into a bar (|←), not a chevron', async () => {
    const { wrapper } = await mountShell('/t/acme/')
    const close = wrapper.get(`${nav} button[aria-label="Close sidebar"]`)
    const chevron = wrapper.get(`${nav} h2 button svg path`).attributes('d')
    expect(close.text()).toBe('')
    expect(close.get('svg').attributes('aria-hidden')).toBe('true')
    // A bar on the left, then a shaft and arrowhead pointing at it.
    expect(close.get('svg path').attributes('d')).toBe('M2 3v10M14 8H5M9 4L5 8l4 4')
    expect(close.get('svg path').attributes('d')).not.toBe(chevron)
    wrapper.unmount()
  })

  it('closes and reopens the sidebar', async () => {
    const { wrapper } = await mountShell('/t/acme/')
    expect(wrapper.find('header button[aria-label="Open sidebar"]').exists()).toBe(false)
    await wrapper.get(`${nav} button[aria-label="Close sidebar"]`).trigger('click')
    expect(wrapper.get(nav).classes()).toContain('md:hidden')
    expect(window.localStorage.getItem('zeroauthy.console.sidebar')).toBe('collapsed')
    await flushPromises()
    const open = wrapper.get('header button[aria-label="Open sidebar"]')
    expect(open.attributes('aria-controls')).toBe('sections-nav')
    expect(document.activeElement).toBe(open.element)
    await open.trigger('click')
    await flushPromises()
    expect(wrapper.get(nav).classes()).not.toContain('md:hidden')
    expect(window.localStorage.getItem('zeroauthy.console.sidebar')).toBeNull()
    expect(document.activeElement).toBe(wrapper.get(`${nav} a`).element)
    wrapper.unmount()
  })
})

describe('Shell loading', () => {
  it('shows a page spinner in main until the tenants have loaded', async () => {
    let release: (() => void) | undefined
    const { services, pinia, i18n } = fakeServices((c) =>
      c.url.endsWith('/api/console/tenants') ? new Promise((r) => { release = () => r({ status: 200, body: [tenant('acme')] }) }) : { status: 404 },
    )
    const load = useTenantsStore().load(services.api)
    const router = memoryRouter()
    const wrapper = mount(Shell, { attachTo: document.body, global: { plugins: [router, pinia, i18n], provide: { [servicesKey as symbol]: services } } })
    await flushPromises()
    expect(wrapper.find('main > [data-testid=shell-loading][role="status"]').exists()).toBe(true)
    release!()
    await load
    await flushPromises()
    expect(wrapper.find('[data-testid=shell-loading]').exists()).toBe(false)
    wrapper.unmount()
  })
})
