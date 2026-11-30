// Schema-driven property panels (Plan 38e, design §7.3). The frozen Phase 1
// catalog (internal/ffschema/catalog.json, D-0200) is imported directly, as a
// lazily loaded chunk, so the console cannot drift from the server's copy.
// The interpreter covers the subset the catalog uses; anything else becomes
// an inline JSON editor (never a dead end). The server's validation stays the
// authority: check() only reports what the schema plainly forbids (LRFF2-6).

export type Schema = Record<string, unknown>
export type Catalog = Record<string, Schema>

export type Field = {
  kind: 'object' | 'string' | 'number' | 'boolean' | 'enum' | 'array' | 'const' | 'oneOf' | 'json'
  path: string[]
  label: string
  required: boolean
  schema?: string
  enum?: string[]
  min?: number
  max?: number
  minLength?: number
  maxLength?: number
  children?: Field[]
  variants?: Variant[]
  item?: Field
}
export type Variant = { schema: string; consts: Record<string, string> }
export type Problem = { path: string[]; key: 'required' | 'enum' | 'range' | 'length' }

let cached: Promise<Catalog> | undefined
export function loadCatalog(): Promise<Catalog> {
  cached ??= import('../../../../../internal/ffschema/catalog.json').then((m) => (m.default as unknown as { $defs: Catalog }).$defs)
  return cached
}

const refName = (s: Schema) => (typeof s.$ref === 'string' ? s.$ref.split('/').pop()! : undefined)

function resolve(c: Catalog, s: Schema, seen = 0): Schema {
  const name = refName(s)
  if (!name || seen > 32) return s
  return resolve(c, c[name] ?? {}, seen + 1)
}

// singleValue is the one value a schema allows (const, or a one-item enum).
function singleValue(c: Catalog, s: Schema): string | undefined {
  const r = resolve(c, s)
  if (typeof r.const === 'string') return r.const
  if (Array.isArray(r.enum) && r.enum.length === 1 && typeof r.enum[0] === 'string') return r.enum[0]
  return undefined
}

function constsOf(c: Catalog, s: Schema): Record<string, string> {
  const out: Record<string, string> = {}
  const props = (resolve(c, s).properties ?? {}) as Record<string, Schema>
  for (const [k, p] of Object.entries(props)) {
    const v = singleValue(c, p)
    if (v !== undefined) out[k] = v
  }
  return out
}

// variantsOf flattens nested oneOf (FormComponent → FormField → FormFieldEmail)
// to the leaf schemas with the discriminator values each fixes.
export function variantsOf(c: Catalog, name: string, depth = 0): Variant[] {
  const s = c[name]
  if (!s || depth > 8) return []
  const branches = s.oneOf as Schema[] | undefined
  if (!branches) return [{ schema: name, consts: constsOf(c, s) }]
  return branches.flatMap((b) => {
    const n = refName(b)
    return n ? variantsOf(c, n, depth + 1) : []
  })
}

export function variantOf(c: Catalog, name: string, value: unknown): string | undefined {
  if (!value || typeof value !== 'object') return undefined
  const v = value as Record<string, unknown>
  const match = variantsOf(c, name).filter((x) => Object.keys(x.consts).length > 0 && Object.entries(x.consts).every(([k, want]) => v[k] === want))
  return match.length === 1 ? match[0].schema : undefined
}

const humanize = (k: string) => k.replace(/_/g, ' ').replace(/^./, (m) => m.toUpperCase())

export function fieldsFor(c: Catalog, name: string): Field {
  return build(c, { $ref: `#/$defs/${name}` }, [], false, 0)
}

function build(c: Catalog, s: Schema, path: string[], required: boolean, depth: number): Field {
  const name = refName(s)
  const r = resolve(c, s)
  const label = humanize(path[path.length - 1] ?? name ?? '')
  const base = { path, label, required, schema: name }
  if (depth > 12) return { ...base, kind: 'json' }
  const one = singleValue(c, r)
  if (one !== undefined) return { ...base, kind: 'const', enum: [one] }
  if (Array.isArray(r.oneOf)) {
    const leaf = name ?? ''
    const variants = leaf ? variantsOf(c, leaf) : []
    return variants.some((v) => Object.keys(v.consts).length) ? { ...base, kind: 'oneOf', variants } : { ...base, kind: 'json' }
  }
  if (Array.isArray(r.enum) && r.enum.every((x) => typeof x === 'string')) return { ...base, kind: 'enum', enum: r.enum as string[] }
  switch (r.type) {
    case 'string':
      return { ...base, kind: 'string', minLength: r.minLength as number | undefined, maxLength: r.maxLength as number | undefined }
    case 'integer':
    case 'number':
      return { ...base, kind: 'number', min: r.minimum as number | undefined, max: r.maximum as number | undefined }
    case 'boolean':
      return { ...base, kind: 'boolean' }
    case 'array': {
      const items = (r.items ?? {}) as Schema
      return { ...base, kind: 'array', item: build(c, items, [...path, '*'], false, depth + 1) }
    }
    case 'object': {
      const props = r.properties as Record<string, Schema> | undefined
      if (!props) return { ...base, kind: 'json' }
      const req = new Set((r.required ?? []) as string[])
      return { ...base, kind: 'object', children: Object.entries(props).map(([k, p]) => build(c, p, [...path, k], req.has(k), depth + 1)) }
    }
  }
  return { ...base, kind: 'json' }
}

// rebase makes f's paths (and its subtree's) relative to f itself, for a
// nested panel whose value is f's own value.
export function rebase(f: Field, drop = f.path.length): Field {
  return {
    ...f,
    path: f.path.slice(drop),
    children: f.children?.map((c) => rebase(c, drop)),
    item: f.item ? rebase(f.item, drop) : undefined,
  }
}

// check reports only plain violations of what the schema states; it never
// rejects a member it does not model.
export function check(f: Field, value: unknown, at: string[] = []): Problem[] {
  const out: Problem[] = []
  if (value === undefined || value === null) return f.required ? [{ path: at, key: 'required' }] : []
  switch (f.kind) {
    case 'object': {
      if (typeof value !== 'object' || Array.isArray(value)) return out
      const v = value as Record<string, unknown>
      for (const ch of f.children ?? []) {
        const k = ch.path[ch.path.length - 1]
        out.push(...check(ch, v[k], [...at, k]))
      }
      return out
    }
    case 'array':
      if (Array.isArray(value) && f.item) value.forEach((x, i) => out.push(...check(f.item!, x, [...at, String(i)])))
      return out
    case 'enum':
      return typeof value === 'string' && f.enum && !f.enum.includes(value) ? [{ path: at, key: 'enum' }] : out
    case 'number':
      if (typeof value === 'number' && ((f.min !== undefined && value < f.min) || (f.max !== undefined && value > f.max))) out.push({ path: at, key: 'range' })
      return out
    case 'string':
      if (typeof value === 'string' && ((f.minLength !== undefined && value.length < f.minLength) || (f.maxLength !== undefined && value.length > f.maxLength))) out.push({ path: at, key: 'length' })
      return out
  }
  return out
}
