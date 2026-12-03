// The sidebar's per-browser state: whether it is closed, and which section
// groups the operator expanded. Like the theme it is a convenience, so
// storage errors are ignored and a bad value reads as the default (all
// groups collapsed). The older collapsed-groups key is no longer read.

const SIDEBAR = 'zeroauthy.console.sidebar'
const GROUPS = 'zeroauthy.console.navGroupsOpen'

export function savedSidebarCollapsed(): boolean {
  try {
    return window.localStorage.getItem(SIDEBAR) === 'collapsed'
  } catch {
    return false
  }
}

export function saveSidebarCollapsed(v: boolean): void {
  try {
    if (v) window.localStorage.setItem(SIDEBAR, 'collapsed')
    else window.localStorage.removeItem(SIDEBAR)
  } catch {
    // Unavailable storage: the choice lasts for this page only.
  }
}

export function savedOpenGroups(): string[] {
  try {
    const v: unknown = JSON.parse(window.localStorage.getItem(GROUPS) ?? '[]')
    return Array.isArray(v) && v.every((g) => typeof g === 'string') ? v : []
  } catch {
    return []
  }
}

export function saveOpenGroups(g: string[]): void {
  try {
    if (g.length) window.localStorage.setItem(GROUPS, JSON.stringify(g))
    else window.localStorage.removeItem(GROUPS)
  } catch {
    // As above.
  }
}
