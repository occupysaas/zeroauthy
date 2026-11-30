import { afterEach, expect, it } from 'vitest'
import { flushPromises, type VueWrapper } from '@vue/test-utils'
import { mountAt } from '../../test/mount'
import type { Reply } from '../../test/services'
import RunnerSandbox from './RunnerSandbox.vue'
const wrappers: VueWrapper[] = []
afterEach(() => { wrappers.splice(0).forEach(w => w.unmount()) })
async function setup(body: unknown, status = 200) {
 const r = await mountAt(RunnerSandbox, '/t/acme/actions', (c): Reply => new URL(c.url).pathname === '/api/system/runner-sandbox' ? { status, body } : { status: 404, body: {} })
 wrappers.push(r.wrapper); await flushPromises(); return r.wrapper
}

it('reports each runner pool and warns when one is not sandboxed', async () => {
 const w = await setup([
  { runner: 'actions', mode: 'linux', self_test: true, network: 'javascript (unix sockets only; TCP unrestricted)' },
  { runner: 'customdb', mode: 'unsandboxed (explicit opt-out)', self_test: false, network: 'javascript (unix sockets only; TCP unrestricted)' },
 ])
 const text = w.text()
 expect(text).toContain('actions'); expect(text).toContain('linux'); expect(text).toContain('TCP unrestricted')
 expect(w.find('[data-testid=sandbox-warning]').text()).toContain('customdb')
})

it('shows nothing when no runner has started or the read fails', async () => {
 expect((await setup([])).find('[data-testid=runner-sandbox]').exists()).toBe(false)
 expect((await setup({ message: 'x' }, 500)).find('[data-testid=runner-sandbox]').exists()).toBe(false)
})
