import { flushPromises, mount } from '@vue/test-utils'
import { describe, expect, it } from 'vitest'
import { createI18n } from 'vue-i18n'
import en from '../../../locales/en'
import { mountAt } from '../../../test/mount'
import { connection } from '../../../test/services'
import ProviderLogo from './ProviderLogo.vue'
import ProviderButton from './ProviderButton.vue'
import List from './List.vue'

const asset = (file: string) => new RegExp(`/${file.replace('.', '\\.')}(?:\\?.*)?$`)

describe('provider logos', () => {
  it.each([
    ['github', 'https://cdn.example/x.png', 'https://cdn.example/x.png'],
    ['github', 'http://cdn.example/x.png', asset('github.svg')],
    ['github', 'javascript:alert(1)', asset('github.svg')],
    ['github', '//cdn.example/x.png', asset('github.svg')],
    ['github', 'not a url', asset('github.svg')],
    ['samlp', undefined, asset('generic-saml.svg')],
    ['oidc', undefined, asset('generic-oidc.svg')],
    ['adfs', undefined, asset('generic-directory.svg')],
    ['ad', undefined, asset('generic-directory.svg')],
    ['oauth1', undefined, asset('generic-oauth2.svg')],
    ['unknown', undefined, asset('generic-oauth2.svg')],
    ['paypal-sandbox', undefined, asset('paypal.svg')],
    ['evernote-sandbox', undefined, asset('evernote.svg')],
    ['salesforce-sandbox', undefined, asset('salesforce.svg')],
  ])('resolves %s with %s', (strategy, iconUrl, expected) => {
    const w = mount(ProviderLogo, { props: { strategy, iconUrl } })
    if (typeof expected === 'string') expect(w.get('img').attributes('src')).toBe(expected)
    else expect(w.get('img').attributes('src')).toMatch(expected)
    expect(w.get('img').attributes()).toMatchObject({ alt: '', width: '20', height: '20' })
    w.unmount()
  })

  it('falls back to the strategy generic after an image fails, and resets on new props', async () => {
    const w = mount(ProviderLogo, { props: { strategy: 'samlp', iconUrl: 'https://cdn.example/x.png' } })
    await w.get('img').trigger('error')
    expect(w.get('img').attributes('src')).toMatch(asset('generic-saml.svg'))
    await w.get('img').trigger('error')
    expect(w.get('img').attributes('src')).toMatch(asset('generic-saml.svg'))
    await w.setProps({ strategy: 'github', iconUrl: undefined })
    expect(w.get('img').attributes('src')).toMatch(asset('github.svg'))
    w.unmount()
  })

  it('falls back from a failed override to built-in, then generic, and resets', async () => {
    const w = mount(ProviderLogo, { props: { strategy: 'github', iconUrl: 'https://cdn.example/missing.png' } })
    await w.get('img').trigger('error')
    expect(w.get('img').attributes('src')).toMatch(asset('github.svg'))
    await w.get('img').trigger('error')
    expect(w.get('img').attributes('src')).toMatch(asset('generic-oauth2.svg'))
    await w.setProps({ iconUrl: 'https://cdn.example/new.png' })
    expect(w.get('img').attributes('src')).toBe('https://cdn.example/new.png')
    w.unmount()
  })

  it('ProviderButton shows logo then text', () => {
    const w = mount(ProviderButton, { props: { strategy: 'google-oauth2', label: 'Google' }, global: { plugins: [createI18n({ legacy: false, locale: 'en', messages: { en } })] } })
    expect(w.element.tagName).toBe('DIV')
    expect(w.element.firstElementChild?.tagName).toBe('IMG')
    expect(w.text()).toBe('Continue with Google')
    w.unmount()
  })

  it.each([['social', 'github'], ['enterprise', 'samlp']])('%s lists show logos before connection names', async (audience, strategy) => {
    const { wrapper: w } = await mountAt(List, `/t/acme/${audience}`, () => ({ status: 200, body: { connections: [connection('con_logo', { name: 'Example', strategy, options: { icon_url: 'https://cdn.example/x.png' } })], total: 1 } }))
    await flushPromises()
    const link = w.get('tbody a')
    expect(link.get('img').attributes('src')).toBe('https://cdn.example/x.png')
    expect(link.element.firstElementChild?.tagName).toBe('IMG')
    expect(link.text()).toBe('Example')
    w.unmount()
  })
})
