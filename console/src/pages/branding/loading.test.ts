import { afterEach, describe, expect, it } from 'vitest'
import { expectLoadingStates, mountAt, openTab } from '../../test/mount'
import Branding from './Branding.vue'
import PhoneProviders from './PhoneProviders.vue'
import PhoneTemplates from './PhoneTemplates.vue'
import Emails from '../emails/Emails.vue'
import EmailProvider from '../emails/EmailProvider.vue'
import CustomDomains from '../custom-domains/CustomDomains.vue'
import DomainDetail from '../custom-domains/DomainDetail.vue'
import SelfServiceList from '../self-service/List.vue'
import SelfServiceDetail from '../self-service/Detail.vue'

afterEach(() => { document.body.innerHTML = '' })

const active = '[role=tabpanel][data-state=active]'
const tab = (name: string) => ({ within: active, open: () => openTab(name) })

describe('branding, email, domain and self-service loading states', () => {
  it('Universal Login editor', () => expectLoadingStates(Branding, '/t/acme/branding', { within: active }))
  it.each(['Prompts', 'Rendering'])('branding %s tab', (name) => expectLoadingStates(Branding, '/t/acme/branding', tab(name)))
  it('phone provider', () => expectLoadingStates(PhoneProviders, '/t/acme/phone-provider'))
  it('phone templates', () => expectLoadingStates(PhoneTemplates, '/t/acme/phone-templates'))
  it('email provider', () => expectLoadingStates(EmailProvider, '/t/acme/email-provider'))
  it('email templates', () => expectLoadingStates(Emails, '/t/acme/emails', { within: active }))
  it.each(['Preview and test'])('email %s tab', (name) => expectLoadingStates(Emails, '/t/acme/emails', tab(name)))
  it('custom domains', () => expectLoadingStates(CustomDomains, '/t/acme/custom-domains'))
  it('custom domain detail', () => expectLoadingStates(DomainDetail, '/t/acme/custom-domains/cd_1'))
  it('self-service profiles', () => expectLoadingStates(SelfServiceList, '/t/acme/self-service'))
  // One read fills both self-service tabs, behind one spinner.
  it('self-service profile detail', () => expectLoadingStates(SelfServiceDetail, '/t/acme/self-service/ssp_1'))

  // Verification is polled in the background: a small spinner by the status
  // while the domain is pending, none once it is ready.
  it.each([['pending_verification', true], ['ready', false]] as const)('domain %s shows background spinner: %s', async (status, shown) => {
    const { wrapper } = await mountAt(DomainDetail, '/t/acme/custom-domains/cd_1', () => ({ status: 200, body: { custom_domain_id: 'cd_1', domain: 'login.acme.test', primary: false, status, type: 'self_managed_certs', verification: { methods: [] } } }))
    expect(document.body.querySelector('.spinner-sm[role=status][data-background]') !== null).toBe(shown)
    wrapper.unmount()
  })
})

// Verification polling stops after its limit; the spinner stops with it.
it('domain background spinner stops when verification polling gives up', async () => {
  const { vi } = await import('vitest')
  vi.useFakeTimers()
  try {
    const { wrapper } = await mountAt(DomainDetail, '/t/acme/custom-domains/cd_1', () => ({ status: 200, body: { custom_domain_id: 'cd_1', domain: 'login.acme.test', primary: false, status: 'pending_verification', type: 'self_managed_certs', verification: { methods: [] } } }))
    expect(document.body.querySelector('[data-background]')).not.toBeNull()
    await vi.advanceTimersByTimeAsync(121 * 5000)
    expect(document.body.querySelector('[data-background]')).toBeNull()
    wrapper.unmount()
  } finally { vi.useRealTimers() }
})

// A route modal hides what is on the page when it opens; the self-service
// tabs must render inside the element that held the spinner, so they are
// hidden too when they arrive after the modal.
it('self-service tabs replace the spinner inside the same region', async () => {
  const { flushPromises } = await import('@vue/test-utils')
  let release: (() => void) | undefined
  const { wrapper } = await mountAt(SelfServiceList, '/t/acme/self-service', () => new Promise((r) => { const prev = release; release = () => { prev?.(); r({ status: 200, body: [] }) } }))
  const region = wrapper.find('.loading-region')
  expect(region.exists()).toBe(true)
  release!(); await flushPromises()
  expect(region.element.isConnected).toBe(true)
  expect(region.find('[role=tablist]').exists()).toBe(true)
  wrapper.unmount()
})
