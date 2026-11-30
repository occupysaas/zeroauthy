import { describe, expect, it } from 'vitest'
import { FlowModel, FormModel, newId } from './model'

const starter = { start: { next_node: 'step_1' }, nodes: [{ id: 'step_1', type: 'STEP', config: { next_node: '$ending', components: [{ id: 'full_name', category: 'FIELD', type: 'TEXT', label: 'Full name' }] } }], ending: { resume_flow: true } }
// An Auth0-export shape: unknown members at every level, coordinates, a
// router, a flow node, and components zeroauthy shows as unavailable.
const exported = {
  messages: { errors: {} }, x_future_member: { kept: [1, 2] }, style: { css: 'h1{}' },
  start: { next_node: 'profile', coordinates: { x: 0, y: 0 }, hidden_fields: [{ key: 'plan' }] },
  nodes: [
    { id: 'profile', type: 'STEP', alias: 'Profile', coordinates: { x: 300, y: 0 }, unknown_node_member: 'kept', config: { next_node: 'save', components: [
      { id: 'email', category: 'FIELD', type: 'EMAIL', required: true },
      { id: 'pay', category: 'FIELD', type: 'PAYMENT', config: { provider: 'STRIPE' } },
      { id: 'widget', category: 'FIELD', type: 'CUSTOM', config: { schema: {}, code: 'x' } },
    ] } },
    { id: 'save', type: 'FLOW', coordinates: { x: 600, y: 0 }, config: { flow_id: 'af_save', next_node: 'route' } },
    { id: 'route', type: 'ROUTER', config: { rules: [{ id: 'gold', condition: { operator: 'EQ', operands: [1, 1] }, next_node: 'profile' }], fallback: '$ending' } },
    { id: 'orphan', type: 'STEP', config: { next_node: '$ending', components: [] } },
  ],
  ending: { resume_flow: true, coordinates: { x: 900, y: 0 } },
}

describe('FormModel (Plan 38e Task 3)', () => {
  it('roundTrip: opening and saving changes nothing', () => {
    for (const d of [starter, exported]) expect(new FormModel(structuredClone(d)).doc()).toEqual(d)
  })

  it('edits keep unknown members and coordinates', () => {
    const m = new FormModel(structuredClone(exported))
    m.set(['nodes', 0, 'config', 'components', 0, 'label'], 'Email address')
    const out = m.doc() as typeof exported
    expect(out.x_future_member).toEqual(exported.x_future_member)
    expect(out.nodes[0].unknown_node_member).toBe('kept')
    expect(out.nodes[0].coordinates).toEqual({ x: 300, y: 0 })
    expect(out.nodes[0].config.components![1]).toEqual(exported.nodes[0].config.components![1])
  })

  it('outline lists nodes reachable from start first and flags the rest', () => {
    const items = new FormModel(structuredClone(exported)).outline()
    expect(items.map((i) => i.id)).toEqual(['profile', 'save', 'route', 'orphan'])
    expect(items.map((i) => i.reachable)).toEqual([true, true, true, false])
    expect(items[0].children?.map((c) => c.id)).toEqual(['email', 'pay', 'widget'])
  })

  it('removeNode repoints every pointer and never leaves one dangling', () => {
    const m = new FormModel(structuredClone(exported))
    expect(m.pointersTo('profile').map((p) => p.kind).sort()).toEqual(['router-rule', 'start'])
    expect(() => m.removeNode('profile', 'profile')).toThrow()
    m.removeNode('profile', 'orphan')
    const out = m.doc() as typeof exported
    expect(out.start.next_node).toBe('orphan')
    expect(out.nodes.find((n) => n.id === 'route')!.config.rules![0].next_node).toBe('orphan')
    const ids = new Set(out.nodes.map((n) => n.id).concat('$ending'))
    for (const p of new FormModel(out).allPointers()) expect(ids.has(p.target)).toBe(true)
  })

  it('duplicate gives unique valid ids', () => {
    const m = new FormModel(structuredClone(exported))
    const a = m.duplicate({ stepId: 'profile', index: 0 })
    const b = m.duplicate({ stepId: 'profile', index: 0 })
    const node = m.duplicate('save')
    const ids = [a, b, node, 'email', 'save']
    expect(new Set(ids).size).toBe(ids.length)
    for (const id of [a, b, node]) expect(id).toMatch(/^[A-Za-z0-9_-]{1,100}$/)
  })

  it('moveComponent within and across steps', () => {
    const m = new FormModel(structuredClone(exported))
    m.moveComponent({ stepId: 'profile', index: 2 }, { stepId: 'profile', index: 0 })
    expect((m.doc() as typeof exported).nodes[0].config.components!.map((c) => c.id)).toEqual(['widget', 'email', 'pay'])
    m.moveComponent({ stepId: 'profile', index: 0 }, { stepId: 'orphan', index: 0 })
    const out = m.doc() as typeof exported
    expect(out.nodes[0].config.components!.map((c) => c.id)).toEqual(['email', 'pay'])
    expect(out.nodes[3].config.components!.map((c) => c.id)).toEqual(['widget'])
  })

  it('addNode and addComponent produce valid shapes; undo restores', () => {
    const m = new FormModel(structuredClone(starter))
    const step = m.addNode('STEP')
    const comp = m.addComponent(step, { category: 'FIELD', type: 'EMAIL' })
    const out = m.doc() as { nodes: { id: string; config: { components: { id: string; type: string }[]; next_node: string } }[] }
    expect(out.nodes[1]).toMatchObject({ id: step, type: 'STEP', config: { next_node: '$ending' } })
    expect(out.nodes[1].config.components[0]).toEqual({ id: comp, category: 'FIELD', type: 'EMAIL' })
    expect(m.undo()).toBe(true)
    expect(m.undo()).toBe(true)
    expect(m.doc()).toEqual(starter)
    expect(m.undo()).toBe(false)
  })

  it('layout keeps saved coordinates and places the rest by depth', () => {
    const lay = new FormModel(structuredClone(exported)).layout()
    expect(lay.get('profile')).toMatchObject({ x: 300, y: 0, depth: 1 })
    expect(lay.get('route')).toMatchObject({ x: 900, depth: 3 })
  })
})

describe('FlowModel', () => {
  const flow = { name: 'f', actions: [{ id: 'a1', type: 'HTTP', action: 'SEND_REQUEST', params: { url: 'https://x.test' } }, { id: 's1', type: 'SLACK', action: 'POST_MESSAGE', params: { connection_id: 'ac_1', text: 'hi' }, vendor_unknown: true }] }
  it('round trips and edits keep vendor actions', () => {
    const m = new FlowModel(structuredClone(flow))
    expect(m.doc()).toEqual(flow)
    const id = m.add({ type: 'JSON', action: 'PARSE_JSON' }, 1)
    m.move(0, 2)
    const out = m.doc() as typeof flow
    expect(out.actions.map((a) => a.id)).toEqual([id, 's1', 'a1'])
    expect(out.actions[1]).toEqual(flow.actions[1])
    m.duplicate(2)
    expect(new Set((m.doc() as typeof flow).actions.map((a) => a.id)).size).toBe(4)
  })
})

it('newId avoids collisions and keeps the identifier format', () => {
  expect(newId(new Set(['step', 'step_2']), 'step')).toBe('step_3')
  expect(newId(new Set(), 'a b/c')).toMatch(/^[A-Za-z0-9_-]{1,100}$/)
})

it('set creates missing containers along a path with repeated segments', () => {
  const m = new FormModel({})
  m.set(['a', 'a', 0, 'a'], 1)
  expect(m.doc()).toEqual({ a: { a: [{ a: 1 }] } })
})
