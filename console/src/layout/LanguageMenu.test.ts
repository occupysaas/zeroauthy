import { flushPromises, mount } from '@vue/test-utils'
import { describe, expect, it, vi } from 'vitest'
import { locales } from '../i18n'
import { fakeServices } from '../test/services'
import LanguageMenu from './LanguageMenu.vue'

describe('LanguageMenu', () => {
  it('lists the locales and applies the choice', async () => {
    const { pinia, i18n } = fakeServices(() => ({ status: 404 }))
    const wrapper = mount(LanguageMenu, { attachTo: document.body, global: { plugins: [pinia, i18n] } })
    const trigger = wrapper.get('button')
    expect(trigger.attributes('aria-label')).toBe('Language')
    expect(trigger.find('svg').exists()).toBe(true)

    await trigger.trigger('keydown', { key: 'Enter' })
    await flushPromises()
    const items = Array.from(document.body.querySelectorAll<HTMLElement>('[role="menuitemradio"]'))
    // Each language by its own name; unreviewed ones say beta (LR46-3).
    expect(items.map((i) => i.textContent?.trim())).toEqual(locales.map((l) => l.name + (l.beta ? ' (beta)' : '')))
    expect(items.find((i) => i.getAttribute('lang') === 'fr')?.textContent).toContain('Français')

    items.find((i) => i.getAttribute('lang') === 'de')!.click()
    await flushPromises()
    await vi.waitFor(() => expect(document.documentElement.lang).toBe('de'))
    expect(localStorage.getItem('zeroauthy.console.locale')).toBe('de')
    expect(i18n.global.t('language')).toBe('Sprache')
    wrapper.unmount()
  })
})
