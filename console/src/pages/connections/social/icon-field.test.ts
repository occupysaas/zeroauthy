import { flushPromises } from '@vue/test-utils'
import { describe, expect, it } from 'vitest'
import { mountAt, apiError, chooseStrategy } from '../../../test/mount'
import { connection } from '../../../test/services'
import Detail from './Detail.vue'
import Create from './Create.vue'

const icon = 'https://acme.example.test/u/icons/test.png'
async function edit(strategy = 'github', iconUrl?: string, uploadStatus = 201, seeded = false) {
  const item = connection('con_icon', { strategy, options: { client_id: 'test', ...(strategy === 'samlp' ? { signInEndpoint: 'https://idp.example.test/login' } : {}), ...(strategy === 'adfs' ? { adfs_server: 'idp.example.test' } : {}), ...(iconUrl ? { icon_url: iconUrl } : {}) } })
  return mountAt(Detail, `/t/acme/${strategy === 'github' ? 'social' : 'enterprise'}/con_icon`, c => {
    if (c.method === 'POST') return uploadStatus === 201 ? { status: 201, body: { icon_url: icon } } : apiError(uploadStatus, 'too_many_icons', 'Limit reached')
    if (c.method === 'PATCH') return { status: 200, body: { ...item, ...(c.body as object) } }
    return { status: 200, body: item }
  }, { seeded })
}
async function pick(w: Awaited<ReturnType<typeof edit>>['wrapper'], file: File) {
  Object.defineProperty(w.get('input[type=file]').element, 'files', { configurable: true, value: [file] })
  await w.get('input[type=file]').trigger('change')
  await flushPromises()
}

describe('connection icon editing', () => {
  it('a seeded tenant can still set a social connection icon, like the rest of the form', async () => {
    const { wrapper: w, calls } = await edit('github', undefined, 201, true)
    expect(w.get('#connection-icon').attributes('disabled')).toBeUndefined()
    await pick(w, new File([new Uint8Array(64)], 'icon.png', { type: 'image/png' }))
    expect(calls.some(c => c.method === 'POST')).toBe(true)
    expect(w.get<HTMLInputElement>('#connection-icon').element.value).toBe(icon)
    w.unmount()
  })
  it('upload sets icon_url using a raw system API POST and updates preview', async () => {
    const { wrapper: w, calls } = await edit()
    await pick(w, new File([new Uint8Array(1024)], 'icon.png', { type: 'image/png' }))
    const call = calls.find(c => c.method === 'POST')!
    expect(call.url).toBe('https://admin.example.test/api/system/tenants/acme/connection-icons')
    expect(call.body).toBeInstanceOf(Blob)
    expect((call.body as Blob).type).toBe('image/png')
    expect((call.body as Blob).size).toBe(1024)
    expect(call.contentType).toBe('image/png')
    expect(w.get<HTMLInputElement>('#connection-icon').element.value).toBe(icon)
    expect(w.get('[data-testid=icon-preview] img').attributes('src')).toBe(icon)
    await w.get('form').trigger('submit'); await flushPromises()
    expect(calls.find(c => c.method === 'PATCH')?.body).toMatchObject({ options: { icon_url: icon } })
    w.unmount()
  })
  it.each([
    [300 * 1024, 'image/png', '256'],
    [1024, 'image/svg+xml', 'PNG'],
  ])('rejects before upload: %s bytes %s', async (size, type, message) => {
    const { wrapper: w, calls } = await edit()
    await pick(w, new File([new Uint8Array(size)], 'icon', { type }))
    expect(w.get('#connection-icon-error').text()).toContain(message)
    expect(calls.filter(c => c.method === 'POST')).toHaveLength(0)
    w.unmount()
  })
  it('server limit error shows on the field', async () => {
    const { wrapper: w } = await edit('github', undefined, 409)
    await pick(w, new File(['png'], 'icon.png', { type: 'image/png' }))
    expect(w.get('#connection-icon-error').text()).toContain('200')
    w.unmount()
  })
  it.each(['github', 'oidc', 'samlp', 'adfs', 'ad'])('http URL refused and cannot be saved for %s', async strategy => {
    const { wrapper: w, calls } = await edit(strategy)
    await w.get('#connection-icon').setValue('http://x/y.png')
    expect(w.get('#connection-icon-error').text()).toContain('HTTPS')
    expect(w.get<HTMLButtonElement>('button[type=submit]').element.disabled).toBe(true)
    await w.get('form').trigger('submit'); await flushPromises()
    expect(calls.filter(c => c.method === 'PATCH')).toHaveLength(0)
    w.unmount()
  })
  it('remove clears the saved option and keeps other options', async () => {
    const { wrapper: w, calls } = await edit('github', icon)
    await w.get('[data-testid=icon-remove]').trigger('click')
    await w.get('form').trigger('submit'); await flushPromises()
    const options = (calls.find(c => c.method === 'PATCH')?.body as { options: Record<string, unknown> }).options
    expect(options).not.toHaveProperty('icon_url')
    expect(options.client_id).toBe('test')
    w.unmount()
  })
  it('edit shows read-only type with the GitHub preview', async () => {
    const { wrapper: w } = await edit()
    expect(w.get('[data-testid=connection-type]').text()).toContain('Continue with GitHub')
    expect(w.get('[data-testid=connection-type] img').attributes('src')).toMatch(/github.svg/)
    expect(w.find('[role=combobox]').exists()).toBe(false)
    expect(w.find('input[name=strategy]').exists()).toBe(false)
    w.unmount()
  })
  it.each(['oidc', 'samlp', 'adfs', 'ad'])('enterprise %s edit saves icon_url in options', async strategy => {
    const { wrapper: w, calls } = await edit(strategy)
    expect(w.get('[data-testid=connection-type]').text()).toContain('Continue with')
    await w.get('#connection-icon').setValue(icon)
    await w.get('form').trigger('submit'); await flushPromises()
    expect(calls.find(c => c.method === 'PATCH')?.body).toMatchObject({ options: { icon_url: icon } })
    w.unmount()
  })
  it('custom create offers the icon field only for oauth2 and saves it', async () => {
    const { wrapper: w, calls } = await mountAt(Create, '/t/acme/social/new', c => c.method === 'POST' ? { status: 400, body: {} } : { status: 200, body: { clients: [], total: 0 } })
    await chooseStrategy(w, 'github')
    expect(w.find('#connection-icon').exists()).toBe(false)
    await chooseStrategy(w, 'oauth2')
    await w.get('#social-name').setValue('custom')
    await w.get('#social-client-id').setValue('test')
    await w.get('#social-client-secret').setValue('throwaway')
    await w.get('#social-authorize').setValue('https://example.test/authorize')
    await w.get('#social-token').setValue('https://example.test/token')
    await w.get('#social-scope').setValue('profile')
    await w.get('#connection-icon').setValue('http://x/y.png')
    expect(w.get<HTMLButtonElement>('button[type=submit]').element.disabled).toBe(true)
    await w.get('#connection-icon').setValue(icon)
    await w.get('form').trigger('submit'); await flushPromises()
    expect(calls.find(c => c.method === 'POST')?.body).toMatchObject({ options: { icon_url: icon } })
    w.unmount()
  })
})
