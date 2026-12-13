import { afterEach, describe, expect, it } from 'vitest'
import { expectLoadingStates, mountAt } from '../../test/mount'
import type { Call } from '../../test/services'
import FormsHome from './FormsHome.vue'
import FormEdit from './FormEdit.vue'
import FlowEdit from './FlowEdit.vue'
import VaultEdit from './VaultEdit.vue'

afterEach(() => { document.body.innerHTML = '' })

const flow = { id: 'af_1', name: 'Enrich', created_at: '2026-11-28T00:00:00Z', updated_at: '2026-11-28T00:00:00Z', actions: [] }
const executions = (c: Call) => new URL(c.url).pathname.endsWith('/executions')
const vault = (c: Call) => new URL(c.url).pathname.includes('vault')
const flowReply = (c: Call) => ({ status: 200, body: vault(c) ? [] : flow })

describe('forms, flows and vault loading states', () => {
  it('forms home', () => expectLoadingStates(FormsHome, '/t/acme/forms'))
  it('form builder', () => expectLoadingStates(FormEdit, '/t/acme/forms/ap_1'))
  it('flow builder', () => expectLoadingStates(FlowEdit, '/t/acme/flows/af_1'))
  it('flow executions', () => expectLoadingStates(FlowEdit, '/t/acme/flows/af_1', { hold: executions, reply: flowReply, within: '[data-testid=flow-executions]' }))
  it('flow builder vault connections', () => expectLoadingStates(FlowEdit, '/t/acme/flows/af_1', { hold: vault, reply: (c) => (executions(c) ? { status: 200, body: { executions: [] } } : flowReply(c)), within: '#flow-builder-panel' }))
  it('vault connection', () => expectLoadingStates(VaultEdit, '/t/acme/flows/vault/vc_1'))

  // The builders show no form, and so no unsaved-changes state, until the
  // document has loaded.
  it.each([[FormEdit, '/t/acme/forms/ap_1', 'form-form'], [FlowEdit, '/t/acme/flows/af_1', 'flow-form']] as const)('%#: builder form waits for the document', async (page, path, testid) => {
    const { wrapper } = await mountAt(page, path, () => new Promise(() => {}))
    expect(wrapper.find(`[data-testid=${testid}]`).exists()).toBe(false)
    wrapper.unmount()
  })
})
