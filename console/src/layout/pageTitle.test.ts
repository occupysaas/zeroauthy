import { afterEach, describe, expect, it } from 'vitest'
import { mount, type VueWrapper } from '@vue/test-utils'
import { defineComponent, h, nextTick, ref } from 'vue'
import { usePageTitle } from './pageTitle'

const frame = () => new Promise((r) => requestAnimationFrame(() => r(undefined)))
const wrappers: VueWrapper[] = []
afterEach(() => { wrappers.splice(0).forEach((w) => w.unmount()); document.body.innerHTML = ''; document.title = '' })

function setup(heading: string) {
  document.title = 'zeroauthy console'
  const path = ref('/t/acme/')
  const tenant = ref<string | undefined>('acme')
  const title = ref(heading)
  const dialog = ref('')
  const Host = defineComponent({
    setup() {
      usePageTitle(path, tenant)
      return () => h('div', [
        h('nav', [h('a', { href: '#', id: 'link' }, 'Users')]),
        h('main', { id: 'main' }, [h('h1', title.value)]),
        dialog.value ? h('div', { role: 'dialog' }, [h('h2', dialog.value), h('input', { id: 'field' })]) : null,
      ])
    },
  })
  const w = mount(Host, { attachTo: document.body })
  wrappers.push(w)
  return { path, tenant, title, dialog }
}

describe('usePageTitle', () => {
  it('names the tab after the heading, the tenant and the console', async () => {
    const s = setup('Users')
    await nextTick(); await frame()
    expect(document.title).toBe('Users · acme · zeroauthy console')
    s.title.value = 'Ada Lovelace'
    await nextTick(); await frame()
    expect(document.title).toBe('Ada Lovelace · acme · zeroauthy console')
  })

  it('leads with an open dialog and does not repeat the tenant', async () => {
    const s = setup('acme')
    s.dialog.value = 'Create role'
    await nextTick(); await frame()
    expect(document.title).toBe('Create role · acme · zeroauthy console')
  })

  it('moves focus to the new heading after navigation, not on a route modal', async () => {
    const s = setup('Users')
    await nextTick(); await frame()
    document.getElementById('link')!.focus()
    s.path.value = '/t/acme/users'
    await nextTick(); await frame()
    const h1 = document.querySelector('h1')!
    expect(document.activeElement).toBe(h1)
    expect(h1.getAttribute('tabindex')).toBe('-1')
    document.getElementById('link')!.focus()
    s.path.value = '/t/acme/users/new'
    s.dialog.value = 'Create user'
    await nextTick(); await frame()
    expect(document.activeElement?.id).toBe('link')
  })
})
