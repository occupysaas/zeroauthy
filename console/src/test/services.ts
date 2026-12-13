import { createPinia, setActivePinia } from 'pinia'
import { reactive } from 'vue'
import { createMemoryHistory, createRouter, type Router } from 'vue-router'
import { Api, type SystemTenant } from '../api/client'
import type { Services } from '../context'
import { createConsoleI18n } from '../i18n'
import { routes } from '../router'

export function tenant(name: string, extra: Partial<SystemTenant> = {}): SystemTenant {
  return {
    name,
    friendly_name: name,
    domains: [],
    host: name + '.example.test',
    management_api_identifier: `https://${name}.example.test/api/v2/`,
    seeded: false,
    reserved: false,
    created_at: '2026-10-18T00:00:00Z',
    ...extra,
  }
}

export type Reply = { status: number; body?: unknown; headers?: Record<string, string> }

export interface Call {
  method: string
  url: string
  body: unknown
  contentType?: string
  authorization?: string
  // form is the multipart body of an upload, as name to text or File.
  form?: Record<string, string | File>
}

// fakeServices answers API calls with handler, signed in, with no guards.
export function fakeServices(handler: (c: Call) => Reply | Promise<Reply>, baseDomain = 'example.test') {
  const calls: Call[] = []
  // pending counts requests the handler hasn't answered yet.
  const pending = { count: 0 }
  const fetchFn = async (url: RequestInfo | URL, init?: RequestInit) => {
    const isForm = init?.body instanceof FormData
    const c: Call = {
      method: init?.method ?? 'GET',
      url: String(url),
      ...(init?.body instanceof Blob ? { contentType: new Headers(init?.headers).get('Content-Type') ?? undefined } : {}),
      authorization: new Headers(init?.headers).get('Authorization') ?? undefined,
      body: init?.body instanceof Blob ? init.body : init?.body && !isForm ? JSON.parse(String(init.body)) : undefined,
      form: isForm ? (Object.fromEntries((init!.body as FormData).entries()) as Record<string, string | File>) : undefined,
    }
    calls.push(c)
    pending.count++
    let r: Reply
    try { r = await handler(c) } finally { pending.count-- }
    return new Response(r.body === undefined ? null : JSON.stringify(r.body), { status: r.status, headers: r.headers })
  }
  const api = new Api('https://admin.example.test', async () => 'token', fetchFn as typeof fetch, baseDomain)
  const auth = {
    user: reactive({ authenticated: true, email: 'op@example.test', sub: 'auth0|op' }),
    login: async () => undefined,
    logout: () => undefined,
    accessToken: async () => 'token',
  }
  const pinia = createPinia()
  setActivePinia(pinia)
  const services = { auth, api } as unknown as Services
  return { services, calls, pinia, pending, i18n: createConsoleI18n('en') }
}

export function memoryRouter(): Router {
  return createRouter({ history: createMemoryHistory('/admin/'), routes })
}

export function client(id: string, extra: Partial<import('../api/client').Client> = {}): import('../api/client').Client {
  return {
    tenant: 'acme',
    client_id: id,
    name: 'App ' + id,
    app_type: 'regular_web',
    is_first_party: true,
    oidc_conformant: true,
    callbacks: [],
    allowed_logout_urls: [],
    web_origins: [],
    allowed_origins: [],
    grant_types: ['authorization_code', 'refresh_token', 'client_credentials'],
    token_endpoint_auth_method: 'client_secret_post',
    jwt_configuration: { alg: 'RS256', lifetime_in_seconds: 36000 },
    refresh_token: { rotation_type: 'non-rotating', expiration_type: 'non-expiring' },
    global: false,
    callback_url_template: false,
    require_pushed_authorization_requests: false,
    client_secret: 'S'.repeat(64),
    ...extra,
  }
}

export function resourceServer(id: string, extra: Partial<import('../api/client').ResourceServer> = {}): import('../api/client').ResourceServer {
  return {
    id,
    identifier: `https://api.example.test/${id}`,
    name: 'API ' + id,
    signing_alg: 'RS256',
    token_lifetime: 86400,
    token_lifetime_for_web: 7200,
    allow_offline_access: false,
    skip_consent_for_verifiable_first_party_clients: false,
    subject_type_authorization: { user: { policy: 'allow_all' }, client: { policy: 'require_client_grant' } },
    enforce_policies: false,
    token_dialect: 'access_token',
    ...extra,
  }
}

export function clientGrant(id: string, clientID: string, audience: string, extra: Partial<import('../api/client').ClientGrant> = {}): import('../api/client').ClientGrant {
  return { id, client_id: clientID, audience, subject_type: 'client', scope: [], ...extra }
}

export function connection(id: string, extra: Partial<import('../api/client').Connection> = {}): import('../api/client').Connection {
  return {
    id,
    name: 'Users ' + id,
    strategy: 'auth0',
    is_domain_connection: false,
    realms: ['Users ' + id],
    options: {
      strategy_version: 2,
      brute_force_protection: true,
      mfa: { active: true, return_enroll_settings: true },
      authentication_methods: { password: { enabled: true } },
      password_options: {
        complexity: { min_length: 15, character_types: [], character_type_rule: 'all', identical_characters: 'allow', sequential_characters: 'allow', max_length_exceeded: 'error' },
        history: { active: false, size: 3 },
        dictionary: { active: false, default: 'en_100k', custom: [] },
        profile_data: { active: false, blocked_fields: ['name', 'email'] },
      },
      acme_custom_flag: { keep: ['me'] },
    },
    ...extra,
  }
}
