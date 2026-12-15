import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { flushPromises, mount } from '@vue/test-utils'
import { afterEach, describe, expect, it } from 'vitest'
import { defineComponent, h } from 'vue'
import { fakeServices, memoryRouter } from '../test/services'
import CreateLink from './CreateLink.vue'
import Modal from './Modal.vue'
import PageHeader from './PageHeader.vue'
import { useTabQuery } from './tabQuery'

afterEach(() => {
  document.body.innerHTML = ''
})

async function withRouter(path = '/t/acme/forms') {
  const { pinia, i18n } = fakeServices(() => ({ status: 404 }))
  const router = memoryRouter()
  await router.push(path)
  return { router, plugins: [router, pinia, i18n] }
}

describe('PageHeader', () => {
  it('renders the title as h1 and the slot after it', async () => {
    const { plugins } = await withRouter()
    const w = mount(PageHeader, { props: { title: 'Forms' }, slots: { default: '<button id="act">Go</button>' }, global: { plugins } })
    expect(w.get('h1').text()).toBe('Forms')
    const h1 = w.get('h1').element
    const act = w.get('#act').element
    expect(h1.compareDocumentPosition(act) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()
  })
})

describe('CreateLink', () => {
  it('renders a link with the primary classes', async () => {
    const { plugins } = await withRouter()
    const w = mount(CreateLink, { props: { to: '/t/acme/forms/new' }, slots: { default: 'Create form' }, global: { plugins } })
    await flushPromises()
    const a = w.get('a[href]')
    expect(a.classes()).toContain('bg-accent')
    expect(a.text()).toBe('Create form')
  })

  it('renders a disabled button when disabled', async () => {
    const { plugins } = await withRouter()
    const w = mount(CreateLink, { props: { to: '/t/acme/forms/new', disabled: true }, slots: { default: 'Create form' }, global: { plugins } })
    expect(w.find('a').exists()).toBe(false)
    expect(w.get('button').attributes('disabled')).toBeDefined()
  })
})

describe('useTabQuery', () => {
  it('falls back and round-trips', async () => {
    const { router, plugins } = await withRouter('/t/acme/forms?tab=bogus')
    let tab!: ReturnType<typeof useTabQuery<'forms' | 'flows' | 'vault'>>
    const Harness = defineComponent({
      setup() {
        tab = useTabQuery(['forms', 'flows', 'vault'] as const, 'forms')
        return () => h('span', tab.value)
      },
    })
    mount(Harness, { global: { plugins } })
    expect(tab.value).toBe('forms')
    tab.value = 'flows'
    await flushPromises()
    expect(router.currentRoute.value.query.tab).toBe('flows')
    expect(tab.value).toBe('flows')
    tab.value = 'forms'
    await flushPromises()
    expect('tab' in router.currentRoute.value.query).toBe(false)
  })
})

describe('Modal full', () => {
  it('adds the full class', async () => {
    const { plugins } = await withRouter()
    mount(Modal, { props: { open: true, title: 'Edit', full: true }, attachTo: document.body, global: { plugins } })
    await flushPromises()
    expect(document.querySelector('.dialog.full')).not.toBeNull()
  })
})

describe('field rows', () => {
  const read = (p: string) => readFileSync(resolve(process.cwd(), p), 'utf8')
  it('aligns buttons in field rows with the inputs, not the labels', () => {
    const css = read('src/ui/app.css')
    expect(css).toMatch(/\.field-row\s*\{[^}]*align-items:\s*flex-start/)
    expect(css).toMatch(/\.field-row > :is\(button, a, \.field-row-action\)\s*\{[^}]*margin-top:\s*calc\(1lh \+ 0\.25rem\)/)
    for (const file of [
      'src/pages/actions/DraftConfiguration.vue',
      'src/pages/actions/Execution.vue',
      'src/pages/actions/Triggers.vue',
      'src/pages/organizations/MemberRoles.vue',
      'src/pages/connections/enterprise/DirectorySync.vue',
      'src/pages/connections/enterprise/Provisioning.vue',
      'src/pages/users/RolesTab.vue',
      'src/pages/users/ExportForm.vue',
      'src/pages/users/IdentitiesTab.vue',
      'src/pages/users/List.vue',
      'src/pages/roles/List.vue',
      'src/pages/groups/List.vue',
      'src/pages/self-service/Detail.vue',
    ]) expect(read(file), file).toContain('field-row')
  })
})
