import { beforeAll, describe, expect, it } from 'vitest'
import { mount } from '@vue/test-utils'
import { fakeServices } from '../../../test/services'
import SchemaForm from './SchemaForm.vue'
import { locate } from './errors'
import { fieldsFor, loadCatalog, type Catalog } from './schema'

let c: Catalog
beforeAll(async () => { c = await loadCatalog() })
const plugins = () => { const { pinia, i18n } = fakeServices(() => ({ status: 404 })); return [pinia, i18n] }

describe('schema-generated property panels (Plan 38e Task 4)', () => {
  it('renders each kind with a label and describes errors', async () => {
    const w = mount(SchemaForm, { props: { catalog: c, field: fieldsFor(c, 'FormStep'), value: { id: 'step_1', type: 'STEP', alias: 'x'.repeat(151) }, idPrefix: 'p' }, global: { plugins: plugins() } })
    const alias = w.get('#p-alias')
    expect(w.get('label[for="p-alias"]').text()).toBe('Alias')
    expect(alias.attributes('aria-describedby')).toContain('p-alias-error')
    expect(w.get('#p-alias-error').text()).not.toBe('')
    expect(w.find('#p-coordinates-x').attributes('type')).toBe('number')
    await alias.setValue('Profile')
    expect(w.emitted('set')!.at(-1)).toEqual([['alias'], 'Profile'])
  })

  it('a type select switches the variant and keeps shared members', async () => {
    const field = fieldsFor(c, 'FormComponent')
    const w = mount(SchemaForm, { props: { catalog: c, field, value: { id: 'email', category: 'FIELD', type: 'EMAIL', label: 'Email', required: true }, idPrefix: 'p' }, global: { plugins: plugins() } })
    await w.get('#p-variant').setValue('FormFieldText')
    const [path, next] = w.emitted('set')!.at(-1) as [string[], Record<string, unknown>]
    expect(path).toEqual([])
    expect(next).toMatchObject({ id: 'email', category: 'FIELD', type: 'TEXT', label: 'Email', required: true })
  })

  it('the JSON fallback edits a subtree and refuses invalid JSON', async () => {
    const w = mount(SchemaForm, { props: { catalog: c, field: fieldsFor(c, 'FormFieldCustomConfigSchema'), value: { a: 1 }, idPrefix: 'p' }, global: { plugins: plugins() } })
    const area = w.get('textarea')
    await area.setValue('{ nope')
    await area.trigger('change')
    expect(w.emitted('set')).toBeUndefined()
    expect(w.text()).toMatch(/JSON/)
    await area.setValue('{"b":2}')
    await area.trigger('change')
    expect(w.emitted('set')!.at(-1)).toEqual([[], { b: 2 }])
  })
})

it('locate maps a server validation location to the item and field', () => {
  const doc = { nodes: [{ id: 'profile', type: 'STEP', config: { components: [{ id: 'email' }, { id: 'name' }] } }, { id: 'save', type: 'FLOW', config: { flow_id: 'x' } }] }
  expect(locate('Payload validation error at /nodes/0/config/components/1/label', doc)).toEqual({ itemId: 'name', path: ['label'] })
  expect(locate('Payload validation error at /nodes/1/config/flow_id', doc)).toEqual({ itemId: 'save', path: ['config', 'flow_id'] })
  expect(locate('Payload validation error at /start/next_node', doc)).toEqual({ itemId: '$start', path: ['next_node'] })
  expect(locate('Payload validation error', doc)).toBeUndefined()
})
