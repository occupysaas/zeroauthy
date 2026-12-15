import { afterEach, describe, expect, it } from 'vitest'
import { mountAt } from '../../test/mount'
import type { Reply } from '../../test/services'
import { activeTab } from './activeTab'
import Library from './Library.vue'
import ActionsLogs from './ActionsLogs.vue'

afterEach(() => { document.body.innerHTML = '' })
const ok = (): Reply => ({ status: 200, body: { actions: [], total: 0, page: 0, per_page: 100, logs: [] } })

describe('Actions tab bar', () => {
  it('marks the section tab that owns each Actions page', () => {
    expect(Object.fromEntries(['actions', 'action-editor', 'action-versions', 'action-test', 'action-triggers', 'action-execution', 'execution-view', 'token-exchange-profiles', 'action-modules', 'action-module-editor', 'action-module-versions'].map((n) => [n, activeTab(n)]))).toEqual({
      actions: 'library', 'action-editor': 'library', 'action-versions': 'library', 'action-test': 'library',
      'action-triggers': 'triggers', 'action-execution': 'execution', 'execution-view': 'execution',
      'token-exchange-profiles': 'tep', 'action-modules': 'modules', 'action-module-editor': 'modules', 'action-module-versions': 'modules',
    })
  })

  it('shows the five sections as tabs, without Actions logs, with Library current', async () => {
    const { wrapper } = await mountAt(Library, '/t/acme/actions', ok)
    const bar = wrapper.get('nav.tabs')
    expect(bar.findAll('a').map((a) => a.text())).toEqual(['Library', 'Triggers', 'Execution lookup', 'Token exchange profiles', 'Modules'])
    expect(bar.findAll('a.tab').length).toBe(5)
    expect(bar.findAll('[aria-current="page"]').map((a) => a.text())).toEqual(['Library'])
    expect(wrapper.text()).not.toContain('Actions logs')
    wrapper.unmount()
  })

  it('leaves the tab bar off Action Logs', async () => {
    const { wrapper } = await mountAt(ActionsLogs, '/t/acme/actions-logs', () => ({ status: 200, body: [] }))
    expect(wrapper.find('nav.tabs').exists()).toBe(false)
    wrapper.unmount()
  })
})
