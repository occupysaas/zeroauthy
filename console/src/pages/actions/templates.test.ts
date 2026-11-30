import { expect, it, vi } from 'vitest'
import { actionTemplates } from './templates'
const code = actionTemplates.find(t => t.id === 'stripe-customer')!.code
const claim = 'https://example.com/stripe_customer_id'
const secret = 'sk_test_fixture_unit'
const event = (app_metadata = {}) => ({ user: { user_id: 'auth0|stripe-unit', email: 'stripe@example.test', name: 'Stripe Unit', app_metadata }, secrets: { STRIPE_SECRET_KEY: secret } })
function setup(source = code, response: () => Promise<unknown> = async () => ({ ok: true, status: 200, json: async () => ({ id: 'cus_unit' }) })) {
  const fetch = vi.fn<(url: string, init: RequestInit) => Promise<unknown>>(response), log = vi.fn()
  const api = { idToken: { setCustomClaim: vi.fn() }, accessToken: { setCustomClaim: vi.fn() }, user: { setAppMetadata: vi.fn() }, access: { deny: vi.fn() } }
  const handler = new Function('exports', 'fetch', 'console', source + '\nreturn exports.onExecutePostLogin;')({}, fetch, { log })
  return { fetch, log, api, handler }
}
it('sends form fields and a stable idempotency key, stores the ID and adds both claims', async () => {
  const { handler, api, fetch, log } = setup()
  await handler(event(), api)
  expect(fetch).toHaveBeenCalledWith('https://api.stripe.com/v1/customers', expect.objectContaining({ method: 'POST', headers: { Authorization: 'Bearer ' + secret, 'Content-Type': 'application/x-www-form-urlencoded', 'Idempotency-Key': 'zeroauthy-customer-auth0|stripe-unit' } }))
  expect(Object.fromEntries(new URLSearchParams(fetch.mock.calls[0]![1].body as string))).toEqual({ email: 'stripe@example.test', name: 'Stripe Unit', 'metadata[zeroauthy_user_id]': 'auth0|stripe-unit' })
  expect(api.user.setAppMetadata).toHaveBeenCalledWith('stripe_customer_id', 'cus_unit')
  expect(api.idToken.setCustomClaim).toHaveBeenCalledWith(claim, 'cus_unit')
  expect(api.accessToken.setCustomClaim).toHaveBeenCalledWith(claim, 'cus_unit')
  expect(log).not.toHaveBeenCalled()
})
it('reuses an existing customer without contacting Stripe', async () => {
  const { handler, api, fetch } = setup()
  await handler(event({ stripe_customer_id: 'cus_existing' }), api)
  expect(fetch).not.toHaveBeenCalled()
  expect(api.idToken.setCustomClaim).toHaveBeenCalledWith(claim, 'cus_existing')
  expect(api.accessToken.setCustomClaim).toHaveBeenCalledWith(claim, 'cus_existing')
  expect(api.user.setAppMetadata).not.toHaveBeenCalled()
})
it.each([
  ['HTTP failure', async () => ({ ok: false, status: 500, json: async () => { throw Error(secret) } }), 500],
  ['network or timeout', async () => { throw Error(secret) }, 0],
  ['invalid response', async () => ({ ok: true, status: 200, json: async () => ({ id: secret }) }), 200],
] as const)('fails open on %s and logs only the status', async (_, response, status) => {
  const { handler, api, log } = setup(code, response)
  await handler(event(), api)
  expect(log.mock.calls).toEqual([['stripe customer: HTTP ' + status]])
  expect(api.idToken.setCustomClaim).not.toHaveBeenCalled()
  expect(api.accessToken.setCustomClaim).not.toHaveBeenCalled()
  expect(api.user.setAppMetadata).not.toHaveBeenCalled()
  expect(api.access.deny).not.toHaveBeenCalled()
})
it('allows a site to deny login on failure by changing FAIL_OPEN', async () => {
  const { handler, api } = setup(code.replace('FAIL_OPEN = true', 'FAIL_OPEN = false'), async () => { throw Error(secret) })
  await handler(event(), api)
  expect(api.access.deny).toHaveBeenCalledWith('Stripe customer unavailable')
})
