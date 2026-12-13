import { flushPromises, mount } from '@vue/test-utils'
import { afterEach, expect, it } from 'vitest'
import { servicesKey } from '../context'
import { useTenantsStore } from '../stores/tenants'
import { fakeServices, memoryRouter, tenant } from '../test/services'
import Callback from './Callback.vue'
import Root from './Root.vue'

afterEach(() => { document.body.innerHTML = '' })

it('shows a labelled page spinner while the sign-in callback completes', async () => {
  const { services, pinia, i18n } = fakeServices(() => ({ status: 404 }))
  let fail: ((e: Error) => void) | undefined
  const auth = { ...(services as unknown as { auth: object }).auth, handleCallback: () => new Promise((_, reject) => { fail = reject }) }
  const router = memoryRouter()
  const wrapper = mount(Callback, { attachTo: document.body, global: { plugins: [router, pinia, i18n], provide: { [servicesKey as symbol]: { ...services, auth } } } })
  await flushPromises()
  const spinner = wrapper.get('.spinner-lg[role="status"]')
  expect(spinner.text()).toBe('Signing you in…')
  fail!(new Error('bad state'))
  await flushPromises()
  expect(wrapper.find('.spinner').exists()).toBe(false)
  expect(wrapper.text()).toContain('bad state')
})

it('shows a page spinner while /admin/ leads to the first tenant', async () => {
  const { services, pinia, i18n } = fakeServices((c) => (c.url.endsWith('/api/console/tenants') ? { status: 200, body: [tenant('acme')] } : { status: 404 }))
  await useTenantsStore().load(services.api)
  const router = memoryRouter()
  const wrapper = mount(Root, { attachTo: document.body, global: { plugins: [router, pinia, i18n], provide: { [servicesKey as symbol]: services } } })
  expect(wrapper.find('.spinner-lg[role="status"]').exists()).toBe(true)
  expect(wrapper.text()).not.toContain('Loading…Loading…')
})
