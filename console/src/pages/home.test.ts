import { afterEach, expect, it } from 'vitest'
import { flushPromises, type VueWrapper } from '@vue/test-utils'
import { expectLoadingStates, mountAt } from '../test/mount'
import Home from './Home.vue'
const wrappers: VueWrapper[] = []
afterEach(() => { wrappers.splice(0).forEach((w) => w.unmount()); document.head.querySelector('meta[name="zeroauthy-version"]')?.remove() })

it('shows the server version and links its changelog and docs at that release', async () => {
  const meta = document.createElement('meta')
  meta.name = 'zeroauthy-version'; meta.content = '1.0.0-rc.1'
  document.head.append(meta)
  const { wrapper } = await mountAt(Home, '/t/acme', () => ({ status: 200, body: [] }))
  wrappers.push(wrapper); await flushPromises()
  expect(wrapper.get('[data-testid=server-version]').text()).toContain('zeroauthy 1.0.0-rc.1')
  const hrefs = wrapper.findAll('a').map((a) => a.attributes('href') ?? '')
  expect(hrefs).toContain('https://github.com/occupysaas/zeroauthy/blob/v1.0.0-rc.1/CHANGELOG.md#100-rc1')
  expect(hrefs).toContain('https://github.com/occupysaas/zeroauthy/blob/v1.0.0-rc.1/docs/console.md')
})

it('shows a spinner in each area while its read is in flight and none once they fail', async () => {
  await expectLoadingStates(Home, '/t/acme')
  const held = () => new Promise<never>(() => {})
  const { wrapper } = await mountAt(Home, '/t/acme', () => held(), { domains: ['login.acme.test'] })
  wrappers.push(wrapper)
  const rows = wrapper.get('[data-testid=home-domains]').findAll('.row')
  expect(rows.length).toBe(2)
  for (const row of rows) expect(row.find('.spinner[role=status]').exists()).toBe(true)
  expect(wrapper.get('[data-testid=daily-activity-region]').find('.spinner').exists()).toBe(true)
  expect(wrapper.get('[data-testid=active-users-region]').find('.spinner').exists()).toBe(true)
  expect(wrapper.get('[data-testid=app-count-region]').find('.spinner').exists()).toBe(true)
})

it('shows a spinner in each domain row while a status re-check runs', async () => {
  let release: (() => void) | undefined
  const body = { domains: [{ domain: 'acme.example.test', ok: false, implicit: true, reason: 'dns' }], cname_target: 'x.example.test', hosting_managed: false }
  const { wrapper } = await mountAt(Home, '/t/acme', (c) => {
    if (c.url.includes('/domains/status') && c.url.includes('refresh=true')) return new Promise((r) => { release = () => r({ status: 200, body }) })
    if (c.url.includes('/domains/status')) return { status: 200, body }
    return { status: 200, body: [] }
  })
  wrappers.push(wrapper)
  expect(wrapper.get('[data-testid=home-domains]').find('.spinner').exists()).toBe(false)
  await wrapper.findAll('button').find((b) => b.text() === 'Check domain connection status')!.trigger('click')
  expect(wrapper.get('[data-testid=home-domains]').find('.row .spinner[role=status]').exists()).toBe(true)
  release!()
  await flushPromises()
  expect(wrapper.get('[data-testid=home-domains]').find('.spinner').exists()).toBe(false)
})
