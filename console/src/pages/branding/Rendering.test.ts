import { pickOption } from '../../test/pickOption'
import { flushPromises } from '@vue/test-utils'
import { describe, expect, it } from 'vitest'
import { mountAt } from '../../test/mount'
import Rendering from './Rendering.vue'
import Branding from './Branding.vue'

const integrity = 'sha384-' + btoa('x'.repeat(48))
const config = { rendering_mode: 'advanced', head_tags: [{ tag: 'script', attributes: { src: 'https://cdn.example.test/app.js', integrity, defer: true } }], context_configuration: ['screen.texts', 'client.metadata.plan'], default_head_tags_disabled: true, use_page_template: true, filters: { match_type: 'excludes_any', clients: [{ metadata: { plan: 'basic' } }], organizations: [{ id: 'org_test' }], domains: [] } }
const open = () => mountAt(Rendering, '/t/acme/branding', () => ({ status: 200, body: config }))

describe('ACUL rendering editor', () => {
  it('is reachable through the Rendering tab', async () => {
    const { wrapper } = await mountAt(Branding, '/t/acme/branding?tab=rendering', () => ({ status: 200, body: {} }))
    expect(wrapper.find('[role=tab][data-state=active]').text()).toBe('Rendering')
    expect(wrapper.find('#rendering-mode').exists()).toBe(true)
    wrapper.unmount()
  })
  it('loads the selected screen and saves the edited structured body', async () => {
    const { wrapper, calls } = await open()
    expect(calls[0]?.url).toMatch(/\/api\/v2\/prompts\/login\/screen\/login\/rendering$/)
    expect((wrapper.get('#rendering-mode').element as HTMLSelectElement).value).toBe('advanced')
    await wrapper.get('#head-0-src').setValue('https://cdn.example.test/edited.js')
    await wrapper.get('form').trigger('submit'); await flushPromises()
    const patch = calls.find(c => c.method === 'PATCH')
    expect(patch?.url).toBe(calls[0]?.url)
    expect(patch?.body).toEqual({ ...config, head_tags: [{ ...config.head_tags[0], attributes: { ...config.head_tags[0]!.attributes, src: 'https://cdn.example.test/edited.js' } }] })
    expect(wrapper.text()).toContain('Changes saved')
    wrapper.unmount()
  })
  it('refuses scripts and stylesheets without integrity before sending', async () => {
    const { wrapper, calls } = await open()
    await wrapper.get('#head-0-integrity').setValue('')
    await wrapper.get('form').trigger('submit'); await flushPromises()
    expect(calls.filter(c => c.method === 'PATCH')).toHaveLength(0)
    expect(wrapper.get('#head-0-integrity-error').text()).toContain('SRI')
    await wrapper.get('#head-0-tag').setValue('link')
    await wrapper.get('#head-0-rel').setValue('stylesheet')
    await wrapper.get('#head-0-href').setValue('https://cdn.example.test/style.css')
    await wrapper.get('#rendering-mode').setValue('standard')
    await wrapper.get('form').trigger('submit')
    expect(wrapper.get('#head-0-integrity-error').text()).toContain('SRI')
    expect(calls.filter(c => c.method === 'PATCH')).toHaveLength(0)
    wrapper.unmount()
  })
  it('maps a server 400 to the relevant head attribute', async () => {
    const { wrapper } = await mountAt(Rendering, '/t/acme/branding', c => c.method === 'GET' ? { status: 200, body: config } : { status: 400, body: { message: 'head tag 0: absolute HTTPS URL required' } })
    await wrapper.get('form').trigger('submit'); await flushPromises()
    expect(wrapper.get('#head-0-src-error').text()).toContain('HTTPS')
    expect(wrapper.get('#head-0-src').attributes('aria-invalid')).toBe('true')
    wrapper.unmount()
  })
  it('offers stored-only screens and displays the notice', async () => {
    const { wrapper, calls } = await open()
    await wrapper.get('#rendering-prompt').setValue('mfa-push'); await flushPromises()
    expect(wrapper.text()).toContain('Stored, not served on zeroauthy')
    expect(calls.at(-1)?.url).toMatch(/\/prompts\/mfa-push\/screen\/mfa-push-challenge-push\/rendering$/)
    wrapper.unmount()
  })
  it('edits tags, dynamic context and metadata filters without executing authored content', async () => {
    const { wrapper, calls } = await open()
    await wrapper.get('[data-add-tag]').trigger('click')
    await wrapper.get('#head-1-tag').setValue('meta')
    await wrapper.get('#head-1-name').setValue('description')
    await wrapper.get('#head-1-content').setValue('<script>alert(1)</script>')
    await wrapper.get('#context-dynamic-0').setValue('tier')
    await wrapper.get('[data-add-context]').trigger('click')
    await wrapper.get('#context-dynamic-1').setValue('second')
    await wrapper.get('[data-add-filter=domains]').trigger('click')
    await wrapper.get('#filter-domains-0-kind').setValue('metadata')
    await wrapper.get('#filter-domains-0-metadata').setValue('{"region":"eu"}')
    await wrapper.get('form').trigger('submit'); await flushPromises()
    const body = calls.find(c => c.method === 'PATCH')?.body as typeof config
    expect(body.head_tags[1]).toEqual({ tag: 'meta', attributes: { name: 'description', content: '<script>alert(1)</script>' } })
    expect(body.context_configuration).toContain('client.metadata.tier')
    expect(body.filters.domains).toEqual([{ metadata: { region: 'eu' } }])
    expect(wrapper.find('script,iframe').exists()).toBe(false)
    wrapper.unmount()
  })
  it('blocks writes on failed reads and reserved tenants', async () => {
    const { wrapper, calls } = await mountAt(Rendering, '/t/acme/branding', () => ({ status: 403, body: { message: 'Denied' } }))
    await wrapper.get('form').trigger('submit'); await flushPromises()
    expect(calls).toHaveLength(1)
    expect(wrapper.get('button[type=submit]').attributes('disabled')).toBeDefined()
    wrapper.unmount()
  })
  it('rejects an SRI digest of the wrong length', async () => {
    const { wrapper, calls } = await open()
    await wrapper.get('#head-0-integrity').setValue('sha384-eA==')
    await wrapper.get('form').trigger('submit'); await flushPromises()
    expect(calls.filter(c => c.method === 'PATCH')).toHaveLength(0)
    expect(wrapper.get('#head-0-integrity-error').text()).toContain('SRI')
    wrapper.unmount()
  })
  it('keeps dynamic metadata keys allowed by the API pattern', async () => {
    const { wrapper, calls } = await open()
    await wrapper.get('#context-dynamic-0').setValue('plan name')
    await wrapper.get('form').trigger('submit'); await flushPromises()
    const body = calls.find(c => c.method === 'PATCH')?.body as typeof config
    expect(body?.context_configuration).toContain('client.metadata.plan name')
    wrapper.unmount()
  })
  it('prevents writes to reserved tenants', async () => {
    const { wrapper, calls } = await mountAt(Rendering, '/t/acme/branding', () => ({ status: 200, body: config }), { reserved: true })
    await wrapper.get('form').trigger('submit'); await flushPromises()
    expect(calls.filter(c => c.method === 'PATCH')).toHaveLength(0)
    expect(wrapper.get('button[type=submit]').attributes('disabled')).toBeDefined()
    wrapper.unmount()
  })
  it('preserves metadata value types and saves standard mode without filters', async () => {
    const value = { ...config, filters: { ...config.filters, clients: [{ metadata: { tier: 2 } }] } }
    const { wrapper, calls } = await mountAt(Rendering, '/t/acme/branding', () => ({ status: 200, body: value }))
    await wrapper.get('form').trigger('submit'); await flushPromises()
    expect((calls.find(c => c.method === 'PATCH')?.body as typeof value).filters.clients).toEqual([{ metadata: { tier: 2 } }])
    calls.length = 0
    await wrapper.get('#rendering-mode').setValue('standard')
    await wrapper.get('#filters input[type=checkbox]').setValue(false)
    await wrapper.get('form').trigger('submit'); await flushPromises()
    const body = calls.find(c => c.method === 'PATCH')?.body as typeof config
    expect(body.rendering_mode).toBe('standard')
    expect(body.filters).toBeNull()
    wrapper.unmount()
  })

  it('omits read-only identities returned by the real GET endpoint', async () => {
    const { wrapper, calls } = await mountAt(Rendering, '/t/acme/branding', () => ({ status: 200, body: { ...config, tenant: 'acme', prompt: 'login', screen: 'login' } }))
    await wrapper.get('form').trigger('submit'); await flushPromises()
    expect(calls.find(c => c.method === 'PATCH')?.body).toEqual(config)
    wrapper.unmount()
  })

})

it('saves application and organization IDs and domain hostnames from suggestions', async () => {
  const { wrapper, calls } = await mountAt(Rendering, '/t/acme/branding', c => {
    if (c.url.includes('/clients?')) return { status: 200, body: { clients: [{ client_id: 'app1', name: 'Portal' }], total: 1 } }
    if (c.url.includes('/organizations/search')) return { status: 200, body: { organizations: [{ id: 'org1', name: 'partners' }] } }
    if (c.url.endsWith('/custom-domains')) return { status: 200, body: [{ domain: 'login.example.test', custom_domain_id: 'cd_1' }] }
    return { status: 200, body: config }
  })
  await wrapper.get('[data-add-filter=clients]').trigger('click')
  await wrapper.get('[data-add-filter=domains]').trigger('click')
  await pickOption(wrapper, 'filter-clients-1-id', 'Port', 'app1')
  await pickOption(wrapper, 'filter-organizations-0-id', 'part', 'org1')
  await pickOption(wrapper, 'filter-domains-0-id', 'login', 'login.example.test')
  await wrapper.get('form').trigger('submit'); await flushPromises()
  expect(calls.find(c => c.method === 'PATCH')?.body).toMatchObject({ filters: {
    clients: [...config.filters.clients, { id: 'app1' }], organizations: [{ id: 'org1' }], domains: [{ id: 'login.example.test' }],
  } })
  wrapper.unmount()
})
