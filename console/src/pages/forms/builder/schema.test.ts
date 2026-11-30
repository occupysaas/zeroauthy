import { beforeAll, describe, expect, it } from 'vitest'
import { check, fieldsFor, loadCatalog, variantOf, variantsOf, type Catalog, type Field } from './schema'

let c: Catalog
beforeAll(async () => { c = await loadCatalog() })

const child = (f: Field, key: string) => f.children?.find((x) => x.path[x.path.length - 1] === key)

describe('schema interpreter (Plan 38e Task 2)', () => {
  it('renders a step: required id, bounded alias, integer coordinates', () => {
    const f = fieldsFor(c, 'FormStep')
    expect(f.kind).toBe('object')
    expect(child(f, 'id')).toMatchObject({ kind: 'string', required: true })
    expect(child(f, 'alias')).toMatchObject({ kind: 'string', maxLength: 150 })
    const xy = child(f, 'coordinates')!
    expect(child(xy, 'x')).toMatchObject({ kind: 'number', min: -999999, max: 999999 })
  })

  it('finds a component variant through nested oneOf by category and type', () => {
    expect(variantOf(c, 'FormComponent', { category: 'FIELD', type: 'EMAIL' })).toBe('FormFieldEmail')
    expect(variantOf(c, 'FormComponent', { category: 'BLOCK', type: 'RICH_TEXT' })).toBe('FormBlockRichText')
    expect(variantOf(c, 'FormComponent', { category: 'FIELD', type: 'NO_SUCH' })).toBeUndefined()
  })

  it('finds a flow action variant by type and action', () => {
    expect(variantOf(c, 'FlowAction', { type: 'HTTP', action: 'SEND_REQUEST' })).toBe('FlowActionHttpSendRequest')
    expect(variantsOf(c, 'FlowAction')).toHaveLength(61) // every leaf action in the frozen catalog
  })

  it('falls back to JSON for free-form objects', () => {
    expect(fieldsFor(c, 'FormFieldCustomConfigSchema').kind).toBe('json')
  })

  it('renders every catalog schema without throwing', () => {
    for (const name of Object.keys(c)) expect(() => fieldsFor(c, name)).not.toThrow()
  })

  it('check reports required, enum and range violations only', () => {
    const f = fieldsFor(c, 'FormStep')
    expect(check(f, { id: 'step_1', type: 'STEP' })).toEqual([])
    expect(check(f, { type: 'STEP' }).map((e) => e.key)).toContain('required')
    expect(check(f, { id: 'a', type: 'STEP', alias: 'x'.repeat(151) }).map((e) => e.path.join('.'))).toContain('alias')
    expect(check(f, { id: 'a', type: 'STEP', coordinates: { x: 1e7, y: 0 } }).map((e) => e.path.join('.'))).toContain('coordinates.x')
    // Unknown members and shapes the interpreter does not model are not its business (LRFF2-6).
    expect(check(f, { id: 'a', type: 'STEP', future_member: { anything: true } })).toEqual([])
  })
})
