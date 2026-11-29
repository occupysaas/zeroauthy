import { ApiError } from '../../api/client'
export { useActionContext as useFormsContext } from '../actions/context'

// A storage plugin without forms_flows.v1 answers 501 (Plan 38b).
export const unavailable = (e: unknown) => e instanceof ApiError && e.status === 501
// The flow actions and vault apps zeroauthy runs (LR38b-1, LR38b-4); others are stored only.
export const coreActions: Record<string, string[]> = {
  FLOW: ['BOOLEAN_CONDITION', 'DELAY_FLOW', 'DO_NOTHING', 'ERROR_MESSAGE', 'MAP_VALUE', 'RETURN_JSON', 'STORE_VARS'],
  JSON: ['CREATE_JSON', 'PARSE_JSON', 'SERIALIZE_JSON'], XML: ['PARSE_XML', 'SERIALIZE_XML'], JWT: ['DECODE_JWT', 'SIGN_JWT', 'VERIFY_JWT'],
  OTP: ['GENERATE_CODE', 'VERIFY_CODE'], EMAIL: ['VERIFY_EMAIL'], HTTP: ['SEND_REQUEST'],
  AUTH0: ['CREATE_USER', 'GET_USER', 'UPDATE_USER', 'SEND_REQUEST', 'SEND_EMAIL', 'SEND_SMS'],
}
export const coreApps = ['HTTP', 'JWT', 'AUTH0']
export const vaultApps = ['HTTP', 'JWT', 'AUTH0', 'ACTIVECAMPAIGN', 'AIRTABLE', 'BIGQUERY', 'CLEARBIT', 'DOCUSIGN', 'GOOGLE_SHEETS', 'HUBSPOT', 'MAILCHIMP', 'MAILJET', 'PIPEDRIVE', 'SALESFORCE', 'SENDGRID', 'SLACK', 'STRIPE', 'TELEGRAM', 'TWILIO', 'WHATSAPP', 'ZAPIER']
export const unavailableComponents = ['PAYMENT', 'GMAPS_ADDRESS', 'AUTH0_VERIFIABLE_CREDENTIALS', 'CUSTOM', 'FILE', 'SOCIAL']

/** storedOnly lists the actions (nested in conditions too) that zeroauthy stores but does not run. */
export function storedOnly(actions: unknown): string[] {
  const out = new Set<string>()
  const walk = (list: unknown) => {
    if (!Array.isArray(list)) return
    for (const a of list) {
      if (!a || typeof a !== 'object') continue
      const { type, action, params } = a as { type?: string; action?: string; params?: { then?: unknown; else?: unknown } }
      if (type && action && !(coreActions[type] ?? []).includes(action)) out.add(`${type} ${action}`)
      if (params) { walk(params.then); walk(params.else) }
    }
  }
  walk(actions)
  return [...out]
}

/** parseObject reads a JSON object from the editor, or throws with the message key. */
export function parseObject(text: string): Record<string, unknown> {
  let v: unknown
  try { v = JSON.parse(text || '{}') } catch { throw new Error('forms.jsonInvalid') }
  if (!v || typeof v !== 'object' || Array.isArray(v)) throw new Error('forms.jsonObject')
  return v as Record<string, unknown>
}

/** A previewable component of a step: no tenant HTML is interpreted. */
export interface PreviewComponent { id: string; category: string; type: string; label: string; text: string; unavailable: boolean }
export interface PreviewStep { id: string; components: PreviewComponent[] }

export function previewSteps(body: Record<string, unknown>): PreviewStep[] {
  const nodes = Array.isArray(body.nodes) ? body.nodes : []
  return nodes.filter((n): n is { id: string; type: string; config?: { components?: unknown[] } } => !!n && typeof n === 'object' && (n as { type?: string }).type === 'STEP')
    .map(n => ({ id: String(n.id), components: (n.config?.components ?? []).filter((c): c is Record<string, unknown> => !!c && typeof c === 'object').map(c => {
      const cfg = (c.config ?? {}) as Record<string, unknown>
      const text = String(cfg.text ?? cfg.content ?? cfg.placeholder ?? '').replace(/<[^>]*>/g, '')
      return { id: String(c.id ?? ''), category: String(c.category ?? ''), type: String(c.type ?? ''), label: String(c.label ?? ''), text, unavailable: unavailableComponents.includes(String(c.type)) }
    }) }))
}
