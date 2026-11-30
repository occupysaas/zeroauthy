import { afterEach, expect, it } from 'vitest'
import { flushPromises, type VueWrapper } from '@vue/test-utils'
import { mountAt } from '../test/mount'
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
