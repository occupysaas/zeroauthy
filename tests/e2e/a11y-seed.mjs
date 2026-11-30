// Extend the shared browser seed only for this lane. All endpoints are inert;
// no delivery or Action execution is needed for the accessibility audit.
import { readFileSync, writeFileSync } from 'node:fs';
import { load, dump } from 'js-yaml';
const seed = load(readFileSync(new URL('./seed.yaml', import.meta.url), 'utf8'));
const tenant = seed.tenants.find(t => t.name === 'e2e');
tenant.users = [{ connection: 'Username-Password-Authentication', email: 'audit@e2e.local', password: 'Audit-Password-2026', email_verified: true, name: 'Audit User' }];
tenant.roles = [{ name: 'Audit reader', description: 'Accessibility fixture' }];
tenant.organizations = [{ name: 'audit-org', display_name: 'Audit organization' }];
tenant.connections.push(
  { name: 'audit-social', strategy: 'google-oauth2', options: { client_id: 'audit', client_secret: '${E2E_A11Y_VAULT_TOKEN}' }, enabled_clients: ['e2e-spa'] },
  { name: 'audit-enterprise', strategy: 'oidc', options: { type: 'front_channel', client_id: 'audit', scopes: 'openid', issuer: 'https://idp.example.invalid', authorization_endpoint: 'https://idp.example.invalid/authorize', jwks_uri: 'https://idp.example.invalid/jwks' }, enabled_clients: ['e2e-spa'] },
);
tenant.actions = [{ name: 'Audit action', runtime: 'node22', supported_triggers: [{ id: 'post-login', version: 'v3' }], code: 'exports.onExecutePostLogin = async () => {};', deploy: false }];
tenant.modules = [{ name: 'Audit module', code: 'exports.audit = () => true;', publish: false }];
tenant.forms = [{ id: 'ap_audit', name: 'Audit form', start: { next_node: '$ending' }, ending: { resume_flow: true } }];
tenant.flows = [{ id: 'af_audit', name: 'Audit flow', actions: [] }];
tenant.flows_vault_connections = [{ id: 'ac_audit', name: 'Audit vault', app_id: 'HTTP', setup: { type: 'BEARER', token: '${E2E_A11Y_VAULT_TOKEN}' } }];
tenant.log_streams = [{ id: 'lst_audit', name: 'Audit logs', type: 'http', status: 'paused', sink: { httpEndpoint: 'https://logs.example.invalid/intake', httpContentFormat: 'JSONARRAY' } }];
tenant.event_streams = [{ id: 'est_abcdefghijklmnopqrstuv', name: 'Audit events', status: 'disabled', subscriptions: [{ event_type: 'user.created' }], destination: { type: 'webhook', configuration: { webhook_endpoint: 'https://events.example.invalid/intake', webhook_authorization: { method: 'bearer', token: '${E2E_A11Y_VAULT_TOKEN}' } } } }];
tenant.network_acls = [{ description: 'Audit ACL', active: false, priority: 100, rule: { action: { block: true }, match: { ipv4_cidrs: ['192.0.2.0/24'] }, scope: 'tenant' } }];
writeFileSync(process.argv[2], dump(seed), { mode: 0o600 });
