import { DOMWrapper, flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import type { Component } from 'vue'
import { servicesKey } from '../context'
import { useTenantsStore } from '../stores/tenants'
import RouteModal from '../ui/RouteModal.vue'
import { viewDepthKey } from 'vue-router'
import type { SystemTenant } from '../api/client'
import { expect } from 'vitest'
import { fakeServices, memoryRouter, tenant, type Call, type Reply } from './services'
import { routes } from '../router'

// mountAt mounts page at path, signed in, with the API answered by handler
// (the tenant list included).
export async function mountAt(page: Component, path: string, handler: (c: Call) => Reply | Promise<Reply>, tenantExtra: Partial<SystemTenant> = {}) {
  const { services, calls, pinia, pending, i18n } = fakeServices((c) =>
    c.url.endsWith('/api/console/tenants') ? { status: 200, body: [tenant('acme', tenantExtra), tenant('system', { reserved: true })] } : handler(c),
  )
  await useTenantsStore().load(services.api)
  calls.length = 0 // keep only the page's own calls
  const router = memoryRouter()
  await router.push(path)
  // A list's RouterView shows its create or edit modal: mounted on its own,
  // the page must still know where it sits among the matched routes.
  const depth = router.currentRoute.value.matched.findIndex((r) => r.components?.default === page)
  const wrapper = mount(page, {
    attachTo: document.body,
    global: { plugins: [router, pinia, i18n], provide: { [servicesKey as symbol]: services, ...(depth >= 0 ? { [viewDepthKey as symbol]: depth + 1 } : {}) } },
  })
  await flushPromises()
  // Once every read has been answered, no spinner may be left on screen.
  if (pending.count === 0) expect(spinners(), `spinner left after every request settled at ${path}`).toEqual([])
  return { wrapper: portaled(wrapper), router, calls, pending }
}

// spinners lists the loading spinners on the page (modals included),
// leaving out background-poll indicators (data-background), which stay up
// between polls while no request is in flight.
export function spinners(): string[] {
  return Array.from(document.body.querySelectorAll('.spinner[role="status"]:not([data-background])')).map((s) => s.closest('[id]')?.id ?? s.parentElement?.className ?? '')
}

const held = () => new Promise<Reply>(() => {})

// expectLoadingStates checks a page's loading states at path: while the
// reads that hold matches are unanswered a spinner shows (inside within, if
// given); once they fail, none is left. Other calls get reply.
export async function expectLoadingStates(page: Component, path: string, opts: { hold?: (c: Call) => boolean; reply?: (c: Call) => Reply | Promise<Reply>; within?: string; open?: (w: VueWrapper) => void | Promise<void>; tenant?: Partial<SystemTenant> } = {}) {
  const hold = opts.hold ?? (() => true)
  const reply = opts.reply ?? (() => apiError(500, 'server_error', 'down'))
  const waiting = await mountAt(page, path, (c) => (c.method === 'GET' && hold(c) ? held() : reply(c)), opts.tenant)
  if (opts.open) { await opts.open(waiting.wrapper); await flushPromises() }
  const scope = opts.within ? waiting.wrapper.find(opts.within) : waiting.wrapper
  expect(scope.exists(), `${opts.within} at ${path}`).toBe(true)
  expect(scope.find('.spinner[role="status"]').exists(), `spinner while loading ${path}`).toBe(true)
  waiting.wrapper.unmount()
  document.body.innerHTML = ''
  const failed = await mountAt(page, path, (c) => (c.method === 'GET' && hold(c) ? apiError(500, 'server_error', 'down') : reply(c)), opts.tenant)
  if (opts.open) { await opts.open(failed.wrapper); await flushPromises() }
  expect(spinners(), `spinner after a failed read at ${path}`).toEqual([])
  failed.wrapper.unmount()
  document.body.innerHTML = ''
}

// portaled lets a test query a page shown as a route modal the same way as
// any other: the modal renders in a portal on document.body, outside the
// mounted element.
function portaled<W extends VueWrapper>(wrapper: W): W {
  if (!wrapper.findComponent(RouteModal).exists()) return wrapper
  const body = new DOMWrapper(document.body)
  const queries = new Set<PropertyKey>(['find', 'findAll', 'get', 'text', 'html'])
  return new Proxy(wrapper, {
    get(target, key, receiver) {
      if (queries.has(key)) return (body[key as keyof DOMWrapper<Element>] as (...a: unknown[]) => unknown).bind(body)
      return Reflect.get(target, key, receiver)
    },
  })
}

// topDialog is the dialog on top: a confirmation opened from a modal page
// sits above that page's own dialog.
export function topDialog(): Element | undefined {
  return Array.from(document.body.querySelectorAll('[role="dialog"]')).at(-1)
}

// dialogCount is how many dialogs are open.
export function dialogCount(): number {
  return document.body.querySelectorAll('[role="dialog"]').length
}

// confirmPrompt presses the confirm button of the dialog on top.
export async function confirmPrompt() {
  topDialog()!.querySelector<HTMLButtonElement>('button[type="submit"]')!.click()
  await flushPromises()
}

export function apiError(status: number, errorCode: string, message: string) {
  return { status, body: { statusCode: status, error: 'Error', errorCode, message } }
}

// routeNamed finds a route by name, a list's child create or edit route
// included.
export function routeNamed(name: string): import('vue-router').RouteRecordRaw | undefined {
  const walk = (rs: import('vue-router').RouteRecordRaw[]): import('vue-router').RouteRecordRaw | undefined => {
    for (const r of rs) {
      if (r.name === name) return r
      const c = r.children && walk(r.children)
      if (c) return c
    }
    return undefined
  }
  return walk(routes)
}

// chooseStrategy picks a connection type in the create form's typeahead,
// the way an operator does: type, then click the option.
export async function chooseStrategy(w: Pick<VueWrapper, 'get'>, strategy: string): Promise<void> {
  await w.get('input[role=combobox]').setValue(strategy)
  await flushPromises()
  await w.get(`[role=option][data-strategy="${strategy}"]`).trigger('click')
  await flushPromises()
}

// openTab selects the tab named name, as a pointer would.
export function openTab(name: string) {
  const trigger = Array.from(document.body.querySelectorAll<HTMLElement>('[role="tab"]')).find((x) => x.textContent?.trim() === name)
  if (!trigger) throw new Error(`no tab ${name}`)
  trigger.dispatchEvent(new MouseEvent('mousedown', { bubbles: true }))
  trigger.focus()
}

// expectReloadKeepsRows checks a paged list: after the first page shows,
// going to the next page keeps the rows on screen, dimmed under a spinner
// with aria-busy, until the next page arrives.
export async function expectReloadKeepsRows(page: Component, path: string, rows: (c: Call, n: number) => Reply, next: string, opts: { open?: () => void | Promise<void>; row?: string } = {}) {
  const row = opts.row ?? 'tbody tr'
  let n = 1, paging = false
  const releases: (() => void)[] = []
  const { wrapper } = await mountAt(page, path, (c) => {
    if (c.method !== 'GET') return { status: 404 }
    if (!paging) return rows(c, n)
    const mine = ++n
    return new Promise<Reply>((r) => { releases.push(() => r(rows(c, mine))) })
  })
  if (opts.open) { await opts.open(); await flushPromises() }
  paging = true
  expect(wrapper.findAll(row).length).toBeGreaterThan(0)
  await wrapper.findAll('button').find((b) => b.text() === next)!.trigger('click')
  await flushPromises()
  const region = wrapper.get('[aria-busy="true"]')
  expect(region.findAll(row).length).toBeGreaterThan(0)
  expect(region.find('.loading-content.is-dimmed').exists()).toBe(true)
  expect(region.find('.loading-overlay .spinner[role="status"]').exists()).toBe(true)
  expect(releases.length).toBeGreaterThan(0)
  releases.forEach((r) => r())
  await flushPromises()
  expect(wrapper.find('[aria-busy="true"]').exists()).toBe(false)
  expect(spinners()).toEqual([])
  wrapper.unmount()
}
