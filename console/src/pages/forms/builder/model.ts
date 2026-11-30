// Document models for the structured builder (Plan 38e, design §7). They
// edit the Phase 1 form and flow JSON in place: every edit is a path into
// the document, so members the builder does not understand (unknown keys,
// coordinates, vendor actions, unavailable components) survive untouched
// (LRFF2-5). Undo keeps the previous documents.

export type FormDoc = Record<string, unknown>
type Obj = Record<string, unknown>
type Node = { id: string; type: string; alias?: string; coordinates?: { x: number; y: number }; config?: Obj } & Obj

export const ENDING = '$ending'
const UNDO_DEPTH = 50
const ID = /^[A-Za-z0-9_-]{1,100}$/

export type CompRef = { stepId: string; index: number }
export type PointerRef = { kind: 'start' | 'step' | 'flow' | 'router-rule' | 'router-fallback'; nodeId?: string; rule?: number }
export type OutlineItem = { id: string; kind: string; label: string; reachable: boolean; children?: OutlineItem[] }

// newId returns base (made a valid forms-custom-identifier) or base_N, not in existing.
export function newId(existing: Set<string>, base: string): string {
  let b = base.replace(/[^A-Za-z0-9_-]/g, '_').slice(0, 90) || 'item'
  if (!ID.test(b)) b = 'item'
  if (!existing.has(b)) return b
  for (let n = 2; ; n++) {
    const id = `${b}_${n}`
    if (!existing.has(id)) return id
  }
}

class History<T> {
  protected cur: T
  private past: T[] = []
  constructor(doc: T) { this.cur = doc }
  protected edit(fn: (d: T) => void): void {
    const next = structuredClone(this.cur)
    fn(next)
    this.past.push(this.cur)
    if (this.past.length > UNDO_DEPTH) this.past.shift()
    this.cur = next
  }
  undo(): boolean {
    const prev = this.past.pop()
    if (prev === undefined) return false
    this.cur = prev
    return true
  }
  doc(): T { return structuredClone(this.cur) }
  set(path: (string | number)[], value: unknown): void {
    this.edit((d) => {
      let at = d as unknown as Obj
      for (let i = 0; i < path.length - 1; i++) {
        const k = path[i]
        at[k] ??= typeof path[i + 1] === 'number' ? [] : {}
        at = at[k] as Obj
      }
      const last = path[path.length - 1]
      if (value === undefined) delete at[last]
      else at[last] = value
    })
  }
}

export class FormModel extends History<FormDoc> {
  private nodesOf(d: FormDoc = this.cur): Node[] { return (d.nodes ?? []) as Node[] }
  private node(id: string, d: FormDoc = this.cur): Node | undefined { return this.nodesOf(d).find((n) => n.id === id) }
  private allIds(d: FormDoc = this.cur): Set<string> {
    const ids = new Set<string>()
    for (const n of this.nodesOf(d)) {
      ids.add(n.id)
      for (const c of ((n.config?.components ?? []) as Obj[])) ids.add(String(c.id))
      for (const r of ((n.config?.rules ?? []) as Obj[])) ids.add(String(r.id))
    }
    return ids
  }

  nodes(): { id: string; type: string; alias?: string }[] {
    return this.nodesOf().map((n) => ({ id: n.id, type: n.type, alias: n.alias }))
  }

  // allPointers lists every node pointer in the document with its target.
  allPointers(d: FormDoc = this.cur): (PointerRef & { target: string })[] {
    const out: (PointerRef & { target: string })[] = []
    const start = d.start as Obj | undefined
    if (typeof start?.next_node === 'string') out.push({ kind: 'start', target: start.next_node })
    for (const n of this.nodesOf(d)) {
      const c = n.config ?? {}
      if (n.type === 'STEP' && typeof c.next_node === 'string') out.push({ kind: 'step', nodeId: n.id, target: c.next_node })
      if (n.type === 'FLOW' && typeof c.next_node === 'string') out.push({ kind: 'flow', nodeId: n.id, target: c.next_node })
      if (n.type === 'ROUTER') {
        ;((c.rules ?? []) as Obj[]).forEach((r, i) => { if (typeof r.next_node === 'string') out.push({ kind: 'router-rule', nodeId: n.id, rule: i, target: r.next_node }) })
        if (typeof c.fallback === 'string') out.push({ kind: 'router-fallback', nodeId: n.id, target: c.fallback })
      }
    }
    return out
  }

  pointersTo(id: string): PointerRef[] {
    return this.allPointers().filter((p) => p.target === id).map((p) => ({ kind: p.kind, nodeId: p.nodeId, rule: p.rule }))
  }

  private write(d: FormDoc, p: PointerRef, target: string): void {
    if (p.kind === 'start') { d.start = { ...((d.start ?? {}) as Obj), next_node: target }; return }
    const n = this.node(p.nodeId!, d)
    if (!n) return
    n.config ??= {}
    if (p.kind === 'router-rule') ((n.config.rules as Obj[])[p.rule!]).next_node = target
    else if (p.kind === 'router-fallback') n.config.fallback = target
    else n.config.next_node = target
  }

  setPointer(p: PointerRef, target: string): void {
    if (target !== ENDING && !this.node(target)) throw new Error('unknown target node')
    this.edit((d) => this.write(d, p, target))
  }

  outline(): OutlineItem[] {
    const order: string[] = []
    const seen = new Set<string>()
    const queue = [String((this.cur.start as Obj | undefined)?.next_node ?? '')]
    const next = (id: string) => this.allPointers().filter((p) => p.nodeId === id).map((p) => p.target)
    while (queue.length) {
      const id = queue.shift()!
      if (!id || id === ENDING || seen.has(id) || !this.node(id)) continue
      seen.add(id)
      order.push(id)
      queue.push(...next(id))
    }
    const all = this.nodesOf()
    const list = [...order, ...all.map((n) => n.id).filter((id) => !seen.has(id))]
    return list.map((id) => {
      const n = this.node(id)!
      const item: OutlineItem = { id, kind: n.type, label: n.alias ?? id, reachable: seen.has(id) }
      if (n.type === 'STEP') item.children = ((n.config?.components ?? []) as Obj[]).map((c) => ({ id: String(c.id), kind: `${c.category}:${c.type}`, label: String(c.label ?? c.id), reachable: seen.has(id) }))
      return item
    })
  }

  addNode(kind: 'STEP' | 'FLOW' | 'ROUTER'): string {
    const id = newId(this.allIds(), kind.toLowerCase())
    const config = kind === 'STEP' ? { components: [], next_node: ENDING } : kind === 'FLOW' ? { flow_id: '', next_node: ENDING } : { rules: [], fallback: ENDING }
    this.edit((d) => { d.nodes = [...this.nodesOf(d), { id, type: kind, config }] })
    return id
  }

  removeNode(id: string, repointTo: string): void {
    if (repointTo === id) throw new Error('cannot repoint a node to itself')
    if (repointTo !== ENDING && !this.node(repointTo)) throw new Error('unknown target node')
    const refs = this.pointersTo(id)
    this.edit((d) => {
      for (const p of refs) this.write(d, p, repointTo)
      d.nodes = this.nodesOf(d).filter((n) => n.id !== id)
    })
  }

  private components(d: FormDoc, stepId: string): Obj[] {
    const n = this.node(stepId, d)
    if (!n || n.type !== 'STEP') throw new Error('not a step')
    n.config ??= {}
    n.config.components ??= []
    return n.config.components as Obj[]
  }

  addComponent(stepId: string, consts: Record<string, string>, at?: number): string {
    const id = newId(this.allIds(), (consts.type ?? 'field').toLowerCase())
    this.edit((d) => {
      const list = this.components(d, stepId)
      list.splice(at ?? list.length, 0, { id, ...consts })
    })
    return id
  }

  moveComponent(from: CompRef, to: CompRef): void {
    this.edit((d) => {
      const [c] = this.components(d, from.stepId).splice(from.index, 1)
      if (!c) throw new Error('no such component')
      this.components(d, to.stepId).splice(to.index, 0, c)
    })
  }

  remove(ref: CompRef): void {
    this.edit((d) => { this.components(d, ref.stepId).splice(ref.index, 1) })
  }

  duplicate(ref: CompRef | string): string {
    const ids = this.allIds()
    if (typeof ref === 'string') {
      const n = this.node(ref)
      if (!n) throw new Error('no such node')
      const copy = structuredClone(n) as Node
      copy.id = newId(ids, ref)
      ids.add(copy.id)
      for (const c of ((copy.config?.components ?? []) as Obj[])) { c.id = newId(ids, String(c.id)); ids.add(String(c.id)) }
      for (const r of ((copy.config?.rules ?? []) as Obj[])) { r.id = newId(ids, String(r.id)); ids.add(String(r.id)) }
      delete copy.coordinates
      this.edit((d) => { d.nodes = [...this.nodesOf(d), copy] })
      return copy.id
    }
    const src = this.components(this.cur, ref.stepId)[ref.index]
    if (!src) throw new Error('no such component')
    const copy = { ...structuredClone(src), id: newId(ids, String(src.id)) }
    this.edit((d) => { this.components(d, ref.stepId).splice(ref.index + 1, 0, copy) })
    return copy.id as string
  }

  // layout places nodes by distance from start: saved coordinates are kept,
  // others get x = 300 × depth and y = 150 × row within their depth.
  layout(): Map<string, { x: number; y: number; depth: number }> {
    const depth = new Map<string, number>()
    const start = String((this.cur.start as Obj | undefined)?.next_node ?? '')
    const queue: [string, number][] = [[start, 1]]
    while (queue.length) {
      const [id, d] = queue.shift()!
      if (!id || id === ENDING || depth.has(id) || !this.node(id)) continue
      depth.set(id, d)
      for (const p of this.allPointers()) if (p.nodeId === id) queue.push([p.target, d + 1])
    }
    const rows = new Map<number, number>()
    const out = new Map<string, { x: number; y: number; depth: number }>()
    for (const n of this.nodesOf()) {
      const d = depth.get(n.id) ?? 0
      const row = rows.get(d) ?? 0
      rows.set(d, row + 1)
      out.set(n.id, n.coordinates ? { x: n.coordinates.x, y: n.coordinates.y, depth: d } : { x: 300 * d, y: 150 * row, depth: d })
    }
    return out
  }
}

export class FlowModel extends History<FormDoc> {
  private list(d: FormDoc = this.cur): Obj[] { return (d.actions ?? []) as Obj[] }
  actions(): Obj[] { return structuredClone(this.list()) }
  private ids(): Set<string> { return new Set(this.list().map((a) => String(a.id))) }

  add(consts: Record<string, string>, at?: number): string {
    const id = newId(this.ids(), (consts.action ?? consts.type ?? 'action').toLowerCase())
    this.edit((d) => { const l = [...this.list(d)]; l.splice(at ?? l.length, 0, { id, ...consts, params: {} }); d.actions = l })
    return id
  }
  move(from: number, to: number): void {
    this.edit((d) => { const l = [...this.list(d)]; const [a] = l.splice(from, 1); l.splice(to, 0, a); d.actions = l })
  }
  duplicate(i: number): string {
    const src = this.list()[i]
    const copy = { ...structuredClone(src), id: newId(this.ids(), String(src.id)) }
    this.edit((d) => { const l = [...this.list(d)]; l.splice(i + 1, 0, copy); d.actions = l })
    return copy.id as string
  }
  remove(i: number): void {
    this.edit((d) => { const l = [...this.list(d)]; l.splice(i, 1); d.actions = l })
  }
}
