import { flushPromises, mount } from '@vue/test-utils'
import { defineComponent, h, nextTick, ref } from 'vue'
import { afterEach, describe, expect, it } from 'vitest'
import { createConsoleI18n } from '../i18n'
import Spinner from './Spinner.vue'
import LoadingRegion from './LoadingRegion.vue'
import { useLoad } from './useLoad'

const i18n = () => createConsoleI18n('en')

afterEach(() => {
  document.body.innerHTML = ''
})

describe('Spinner', () => {
  it('announces "Loading…" as a polite status, hidden unless a label is asked for', () => {
    const w = mount(Spinner, { global: { plugins: [i18n()] } })
    const status = w.get('[role="status"]')
    expect(status.classes()).toContain('spinner')
    // role=status is already a polite live region. No explicit aria-live:
    // modals (reka-ui, through aria-hidden's hideOthers) leave every
    // [aria-live] subtree unhidden, which would expose the page behind a
    // modal opened while it loads.
    expect(status.attributes('aria-live')).toBeUndefined()
    expect(status.get('.spinner-label').text()).toBe('Loading…')
    expect(status.get('.spinner-label').classes()).toContain('visually-hidden')
    expect(status.find('.spinner-ring').exists()).toBe(true)
  })

  it('shows the label beside the ring when label is set', () => {
    const w = mount(Spinner, { props: { label: true }, global: { plugins: [i18n()] } })
    expect(w.get('.spinner-label').classes()).not.toContain('visually-hidden')
    expect(w.get('.spinner-label').text()).toBe('Loading…')
  })

  it('shows custom text as the label', () => {
    const w = mount(Spinner, { props: { label: 'Loading email settings…' }, global: { plugins: [i18n()] } })
    expect(w.get('.spinner-label').text()).toBe('Loading email settings…')
    expect(w.get('.spinner-label').classes()).not.toContain('visually-hidden')
  })

  it.each([
    ['sm', 'spinner-sm'],
    ['md', 'spinner-md'],
    ['lg', 'spinner-lg'],
  ] as const)('size %s uses %s', (size, cls) => {
    const w = mount(Spinner, { props: { size }, global: { plugins: [i18n()] } })
    expect(w.get('.spinner').classes()).toContain(cls)
  })

  it('defaults to the panel size', () => {
    const w = mount(Spinner, { global: { plugins: [i18n()] } })
    expect(w.get('.spinner').classes()).toContain('spinner-md')
  })
})

describe('LoadingRegion', () => {
  const slot = { default: () => h('p', { class: 'content' }, 'rows') }

  it('shows only the spinner on first load', () => {
    const w = mount(LoadingRegion, { props: { loading: true, loaded: false }, slots: slot, global: { plugins: [i18n()] } })
    expect(w.find('.spinner').exists()).toBe(true)
    expect(w.find('.content').exists()).toBe(false)
    expect(w.attributes('aria-busy')).toBe('true')
  })

  it('keeps content dimmed under an overlay spinner on reload', () => {
    const w = mount(LoadingRegion, { props: { loading: true, loaded: true, minHeight: 'panel' }, slots: slot, global: { plugins: [i18n()] } })
    expect(w.find('.content').exists()).toBe(true)
    expect(w.attributes('aria-busy')).toBe('true')
    expect(w.classes()).toContain('loading-region')
    expect(w.classes()).toContain('min-h-panel')
    expect(w.get('.loading-overlay').find('.spinner').exists()).toBe(true)
    expect(w.get('.loading-content').classes()).toContain('is-dimmed')
  })

  it('renders the content and no spinner when not loading', () => {
    const w = mount(LoadingRegion, { props: { loading: false, loaded: true }, slots: slot, global: { plugins: [i18n()] } })
    expect(w.find('.content').exists()).toBe(true)
    expect(w.find('.spinner').exists()).toBe(false)
    expect(w.attributes('aria-busy')).toBeUndefined()
  })

  it('renders the content when loading finished without data (empty or error)', () => {
    const w = mount(LoadingRegion, { props: { loading: false, loaded: false }, slots: slot, global: { plugins: [i18n()] } })
    expect(w.find('.content').exists()).toBe(true)
    expect(w.find('.spinner').exists()).toBe(false)
  })
})

type Deferred<T> = { promise: Promise<T>; resolve: (v: T) => void; reject: (e: unknown) => void }
function deferred<T>(): Deferred<T> {
  let resolve!: (v: T) => void, reject!: (e: unknown) => void
  const promise = new Promise<T>((res, rej) => { resolve = res; reject = rej })
  return { promise, resolve, reject }
}

function harness<T>(key: () => unknown, read: () => Promise<T>) {
  let state!: ReturnType<typeof useLoad<T>>
  const C = defineComponent({ setup() { state = useLoad(key, read); return () => h('div') } })
  const w = mount(C)
  return { w, state: () => state }
}

describe('useLoad', () => {
  it('sets loading before the request and data after success', async () => {
    const d = deferred<string>()
    const { state } = harness(() => 'k', () => d.promise)
    expect(state().loading.value).toBe(true)
    expect(state().loaded.value).toBe(false)
    d.resolve('rows')
    await flushPromises()
    expect(state().loading.value).toBe(false)
    expect(state().loaded.value).toBe(true)
    expect(state().data.value).toBe('rows')
    expect(state().error.value).toBe('')
  })

  it('sets error and clears loading after failure', async () => {
    const d = deferred<string>()
    const { state } = harness(() => 'k', () => d.promise)
    d.reject(new Error('boom'))
    await flushPromises()
    expect(state().loading.value).toBe(false)
    expect(state().loaded.value).toBe(false)
    expect(state().error.value).toBe('boom')
  })

  it('ignores a superseded response and keeps loading until the newer one answers', async () => {
    const first = deferred<string>(), second = deferred<string>()
    const replies = [first, second]
    const { state } = harness(() => 'k', () => replies.shift()!.promise)
    void state().load()
    second.resolve('new')
    await flushPromises()
    expect(state().data.value).toBe('new')
    expect(state().loading.value).toBe(false)
    first.resolve('old')
    await flushPromises()
    expect(state().data.value).toBe('new')
    expect(state().loading.value).toBe(false)
  })

  it('a superseded response settling first never clears the newer spinner', async () => {
    const first = deferred<string>(), second = deferred<string>()
    const replies = [first, second]
    const { state } = harness(() => 'k', () => replies.shift()!.promise)
    void state().load()
    first.reject(new Error('old'))
    await flushPromises()
    expect(state().loading.value).toBe(true)
    expect(state().error.value).toBe('')
    second.resolve('new')
    await flushPromises()
    expect(state().loading.value).toBe(false)
    expect(state().data.value).toBe('new')
  })

  it('re-runs when the key changes and load() retries', async () => {
    const key = ref('a')
    const calls: string[] = []
    const { state } = harness(() => key.value, async () => { calls.push(key.value); return key.value })
    await flushPromises()
    key.value = 'b'
    await nextTick()
    await flushPromises()
    expect(calls).toEqual(['a', 'b'])
    expect(state().data.value).toBe('b')
    await state().load()
    expect(calls).toEqual(['a', 'b', 'b'])
  })

  it('keeps loaded true during a reload so content can stay on screen', async () => {
    const replies = [deferred<string>(), deferred<string>()]
    const [a, b] = replies
    const { state } = harness(() => 'k', () => replies.shift()!.promise)
    a!.resolve('one')
    await flushPromises()
    void state().load()
    expect(state().loading.value).toBe(true)
    expect(state().loaded.value).toBe(true)
    b!.resolve('two')
    await flushPromises()
    expect(state().data.value).toBe('two')
  })
})

describe('usePanel', () => {
  it('reports loaded after a read and resets it when the key changes', async () => {
    const { usePanel } = await import('../pages/organizations/context')
    const key = ref('a')
    const replies = [deferred<string>(), deferred<string>()]
    const [a, b] = replies
    let state!: ReturnType<typeof usePanel<string>>
    mount(defineComponent({ setup() { state = usePanel(() => key.value, () => replies.shift()!.promise, () => {}); return () => h('div') } }))
    expect(state.loaded.value).toBe(false)
    a!.resolve('one')
    await flushPromises()
    expect(state.loaded.value).toBe(true)
    key.value = 'b'
    await nextTick()
    expect(state.loaded.value).toBe(false)
    expect(state.loading.value).toBe(true)
    b!.resolve('two')
    await flushPromises()
    expect(state.loaded.value).toBe(true)
  })
})
