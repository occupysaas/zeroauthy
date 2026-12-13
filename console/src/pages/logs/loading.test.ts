import { afterEach, describe, expect, it } from 'vitest'
import { flushPromises } from '@vue/test-utils'
import { expectLoadingStates, expectReloadKeepsRows, mountAt } from '../../test/mount'
import LogsList from './LogsList.vue'
import LogDetail from './LogDetail.vue'
import LogStreams from '../log-streams/StreamsList.vue'
import LogStreamEdit from '../log-streams/StreamEdit.vue'
import EventStreams from '../event-streams/StreamsList.vue'
import EventStreamEdit from '../event-streams/StreamEdit.vue'
import Deliveries from '../event-streams/Deliveries.vue'
import ActionsLogs from '../actions/ActionsLogs.vue'
import ExecutionView from '../actions/ExecutionView.vue'

afterEach(() => { document.body.innerHTML = '' })

const logs = (n: number) => ({ status: 200, body: { logs: Array.from({ length: 3 }, (_, i) => ({ log_id: `l${n}${i}`, date: '2026-12-12T00:00:00Z', type: 's', description: `log ${n}${i}` })), total: 60, start: 0, limit: 20, length: 3 } })
const background = () => document.body.querySelector('.spinner-sm[role=status][data-background]') !== null

describe('monitoring loading states', () => {
  it('logs search', () => expectLoadingStates(LogsList, '/t/acme/logs'))
  it('logs keep their rows while the next page loads', () => expectReloadKeepsRows(LogsList, '/t/acme/logs', (_c, n) => logs(n), 'Next'))
  it('log detail', () => expectLoadingStates(LogDetail, '/t/acme/logs/l1'))
  it('log streams', () => expectLoadingStates(LogStreams, '/t/acme/log-streams'))
  it('log stream edit', () => expectLoadingStates(LogStreamEdit, '/t/acme/log-streams/ls_1'))
  it('event streams', () => expectLoadingStates(EventStreams, '/t/acme/event-streams'))
  it('event stream edit', () => expectLoadingStates(EventStreamEdit, '/t/acme/event-streams/es_1'))
  it('event deliveries', () => expectLoadingStates(Deliveries, '/t/acme/event-streams/es_1/deliveries'))
  it('Actions logs', () => expectLoadingStates(ActionsLogs, '/t/acme/actions-logs'))
  it('Actions execution', () => expectLoadingStates(ExecutionView, '/t/acme/actions/executions/ex_1'))

  // Live tail polls in the background: a small spinner beside the heading.
  it('logs live tail shows a background spinner only while live', async () => {
    const { wrapper } = await mountAt(LogsList, '/t/acme/logs', (c) => (new URL(c.url).searchParams.has('from') || c.url.includes('tail') ? { status: 200, body: [] } : logs(1)))
    expect(background()).toBe(false)
    await wrapper.get('#logs-live').setValue(true); await flushPromises()
    expect(background()).toBe(true)
    await wrapper.get('#logs-live').setValue(false); await flushPromises()
    expect(background()).toBe(false)
    wrapper.unmount()
  })
  it('Actions logs live tail shows a background spinner', async () => {
    const { wrapper } = await mountAt(ActionsLogs, '/t/acme/actions-logs', () => ({ status: 200, body: [] }))
    expect(background()).toBe(true)
    wrapper.unmount()
  })
})

// The live-tail spinner sits beside the heading, not in it, so the heading's
// name stays "Logs".
it('live-tail spinner is outside the heading', async () => {
  const { wrapper } = await mountAt(ActionsLogs, '/t/acme/actions-logs', () => ({ status: 200, body: [] }))
  expect(document.body.querySelector('[data-background]')).not.toBeNull()
  expect(wrapper.get('h1').find('.spinner').exists()).toBe(false)
  wrapper.unmount()
})
