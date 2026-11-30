// Maps the server's catalog validation message (LR38b-5: "Payload validation
// error at /nodes/1/config/components/0/label") to the builder item and the
// field path inside it, so the builder can focus it (Plan 38e Task 4).
export type Located = { itemId: string; path: string[] }

export function locate(message: string, doc: Record<string, unknown>): Located | undefined {
  const m = /validation error at (\/\S*)/.exec(message)
  if (!m) return undefined
  const parts = m[1].split('/').slice(1).map((p) => p.replace(/~1/g, '/').replace(/~0/g, '~'))
  if (parts[0] === 'start' || parts[0] === 'ending') return { itemId: '$' + parts[0], path: parts.slice(1) }
  if (parts[0] === 'actions' && parts[1] !== undefined) {
    const a = (doc.actions as { id?: string }[] | undefined)?.[Number(parts[1])]
    return a?.id ? { itemId: a.id, path: parts.slice(2) } : undefined
  }
  if (parts[0] !== 'nodes' || parts[1] === undefined) return parts.length ? { itemId: '$form', path: parts } : undefined
  const node = (doc.nodes as { id: string; config?: { components?: { id: string }[] } }[] | undefined)?.[Number(parts[1])]
  if (!node) return undefined
  if (parts[2] === 'config' && parts[3] === 'components' && parts[4] !== undefined) {
    const comp = node.config?.components?.[Number(parts[4])]
    if (comp) return { itemId: comp.id, path: parts.slice(5) }
  }
  return { itemId: node.id, path: parts.slice(2) }
}
