import { afterEach, expect, it } from 'vitest'
import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import { mountAt } from '../test/mount'
import { fakeServices, memoryRouter, tenant, type Call, type Reply } from '../test/services'
import { servicesKey } from '../context'
import { useTenantsStore } from '../stores/tenants'
import { docURL } from '../links'
import Home from './Home.vue'

const wrappers: VueWrapper[] = []
afterEach(() => wrappers.splice(0).forEach((w) => w.unmount()))

const isVersion = (c: Call) => new URL(c.url).pathname === '/api/system/version'
const answer = (version: Reply) => (c: Call): Reply => (isVersion(c) ? version : { status: 200, body: [] })

it('tells operators that a newer release is available', async () => {
  const url = 'https://github.com/occupysaas/zeroauthy/releases/tag/v1.0.1'
  const { wrapper } = await mountAt(Home, '/t/acme', answer({ status: 200, body: { current: '1.0.0', latest: '1.0.1', url } }))
  wrappers.push(wrapper); await flushPromises()
  const banner = wrapper.get('[data-testid=update-available]')
  expect(banner.text()).toContain('zeroauthy 1.0.1 is available. You are running 1.0.0.')
  const hrefs = banner.findAll('a').map((a) => a.attributes('href'))
  expect(hrefs).toEqual([url, docURL('upgrading.md', '1.0.1')])
})

it('shows nothing when this is the newest release', async () => {
  const { wrapper } = await mountAt(Home, '/t/acme', answer({ status: 200, body: { current: '1.0.1' } }))
  wrappers.push(wrapper); await flushPromises()
  expect(wrapper.find('[data-testid=update-available]').exists()).toBe(false)
})

it('shows nothing, and no error, when the check fails', async () => {
  const { wrapper } = await mountAt(Home, '/t/acme', answer({ status: 500, body: { statusCode: 500, error: 'x', message: 'boom' } }))
  wrappers.push(wrapper); await flushPromises()
  expect(wrapper.find('[data-testid=update-available]').exists()).toBe(false)
  expect(wrapper.text()).not.toContain('boom')
})

it('does not ask for tenant-only operators, who cannot upgrade', async () => {
  const { services, calls, pinia, i18n } = fakeServices((c) =>
    c.url.endsWith('/api/console/tenants') ? { status: 200, body: [tenant('acme')] } : { status: 200, body: [] },
  )
  await useTenantsStore().load(services.api)
  const router = memoryRouter()
  await router.push('/t/acme')
  const wrapper = mount(Home, { attachTo: document.body, global: { plugins: [router, pinia, i18n], provide: { [servicesKey as symbol]: services } } })
  wrappers.push(wrapper); await flushPromises()
  expect(calls.some(isVersion)).toBe(false)
  expect(wrapper.find('[data-testid=update-available]').exists()).toBe(false)
})
