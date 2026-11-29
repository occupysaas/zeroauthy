import { flushPromises } from '@vue/test-utils'
import { expect, it } from 'vitest'
import { mountAt } from '../../test/mount'
import Detail from './Detail.vue'

it('lists the user connected accounts read-only, without tokens', async () => {
  const account = { id: 'cac_1', connection: 'google-oauth2', connection_id: 'con_g', strategy: 'google-oauth2', access_type: 'offline', scopes: ['openid', 'calendar'], created_at: '2026-11-28T12:00:00Z' }
  const { wrapper, calls } = await mountAt(Detail, '/t/acme/users/auth0%7Cabc', c => ({ status: 200, body: c.url.includes('/connected-accounts') ? { connected_accounts: [account] } : { user_id: 'auth0|abc', name: 'Member', identities: [] } }))
  const trigger = Array.from(document.body.querySelectorAll<HTMLElement>('[role="tab"]')).find(t => t.textContent?.trim() === 'Connected accounts')!
  trigger.dispatchEvent(new MouseEvent('mousedown', { bubbles: true })); trigger.focus(); await flushPromises()
  expect(calls.at(-1)!.url).toContain('/users/auth0%7Cabc/connected-accounts?take=20')
  const tab = wrapper.find('[data-testid="connected-accounts"]')
  expect(tab.text()).toContain('google-oauth2')
  expect(tab.text()).toContain('openid calendar')
  expect(tab.find('button').exists()).toBe(false)
  wrapper.unmount()
})
