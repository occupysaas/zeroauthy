import { afterEach, describe, expect, it } from 'vitest'
import { mountAt } from '../../test/mount'
import type { Call, Reply } from '../../test/services'
import Passwordless from './Passwordless.vue'

afterEach(() => { document.body.innerHTML = '' })

function respond(c: Call): Reply {
  const path = new URL(c.url).pathname
  if (path.endsWith('/clients')) return { status: 200, body: { clients: [], total: 0 } }
  if (path.endsWith('/branding/phone/providers')) return { status: 200, body: { providers: [] } }
  return { status: 200, body: [] }
}
const triggers = (w: Awaited<ReturnType<typeof mountAt>>['wrapper']) => w.findAll('[role="tab"]')
const active = (w: Awaited<ReturnType<typeof mountAt>>['wrapper']) => w.get('[role="tab"][data-state="active"]').text()

describe('Passwordless page', () => {
  it('shows Email first and links to the email provider', async () => {
    const { wrapper } = await mountAt(Passwordless, '/t/acme/passwordless', respond)
    expect(wrapper.get('h1').text()).toBe('Passwordless')
    expect(triggers(wrapper).map((t) => t.text())).toEqual(['Email', 'SMS'])
    expect(active(wrapper)).toBe('Email')
    const link = wrapper.get('[data-provider-link]')
    expect(link.attributes('href')).toMatch(/\/t\/acme\/email-provider$/)
    expect(link.text()).toBe('Email provider settings')
    wrapper.unmount()
  })

  it('opens the SMS tab from ?tab=sms and links to the phone provider', async () => {
    const { wrapper } = await mountAt(Passwordless, '/t/acme/passwordless?tab=sms', respond)
    expect(active(wrapper)).toBe('SMS')
    const link = wrapper.get('[data-provider-link]')
    expect(link.attributes('href')).toMatch(/\/t\/acme\/phone-provider$/)
    expect(link.text()).toBe('Phone provider settings')
    wrapper.unmount()
  })

  it('falls back to Email for an unknown tab', async () => {
    const { wrapper } = await mountAt(Passwordless, '/t/acme/passwordless?tab=bogus', respond)
    expect(active(wrapper)).toBe('Email')
    wrapper.unmount()
  })
})
