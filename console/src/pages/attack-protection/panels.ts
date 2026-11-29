import { field, providers, type Panel } from '../settings/forms'
import type { BotDetectionUpdate, BruteForceProtectionUpdate, SuspiciousIpThrottlingUpdate, BreachedPasswordDetectionUpdate, CaptchaUpdate } from '../../api/client'
const enabled = () => field('enabled', 'toggle')
const shields = (path = 'shields') => field(path, 'lines', { hint: 'policy.shieldsHint' })
const allowlist = () => field('allowlist', 'lines', { hint: 'policy.allowlistHint' })
export const protectionPanels: Panel[] = [
  { key: 'brute', title: 'policy.brute', hint: 'policy.bruteHint', load: (a, t) => a.getBruteForceProtection(t), save: (a, t, p) => a.updateBruteForceProtection(t, p as BruteForceProtectionUpdate), fields: [enabled(), field('max_attempts', 'number', { min: 1, max: 100 }), field('mode', undefined, { options: ['count_per_identifier_and_ip', 'count_per_identifier'] }), shields(), allowlist(), field('form_submission_mode', undefined, { options: ['auto', 'manual'], hint: 'policy.future' })] },
  { key: 'ip', title: 'policy.suspicious', hint: 'policy.ipHint', load: (a, t) => a.getSuspiciousIpThrottling(t), save: (a, t, p) => a.updateSuspiciousIpThrottling(t, p as SuspiciousIpThrottlingUpdate), fields: [enabled(), shields(), allowlist(), ...['pre-login', 'pre-user-registration', 'pre-custom-token-exchange'].flatMap(stage => [field(`stage.${stage}.max_attempts`, 'number', { min: 1, hint: 'policy.capacityHint' }), field(`stage.${stage}.rate`, 'number', { min: 1, hint: 'policy.rateHint' })])] },
  { key: 'breach', title: 'policy.breach', hint: 'policy.breachHint', load: (a, t) => a.getBreachedPasswordDetection(t), save: (a, t, p) => a.updateBreachedPasswordDetection(t, p as BreachedPasswordDetectionUpdate), fields: [enabled(), shields(), field('method', undefined, { options: ['standard', 'enhanced'], hint: 'policy.methodHint' }), field('admin_notification_frequency', 'lines', { hint: 'policy.frequencyHint' }), shields('stage.pre-user-registration.shields'), shields('stage.pre-change-password.shields')] },
  { key: 'bot', title: 'policy.bot', hint: 'policy.botHint', load: (a, t) => a.getBotDetection(t), save: (a, t, p) => a.updateBotDetection(t, p as BotDetectionUpdate), fields: [field('bot_detection_level', undefined, { options: ['low', 'medium', 'high'] }), ...['challenge_password_policy', 'challenge_password_reset_policy', 'challenge_passwordless_policy'].map(path => field(path, undefined, { options: ['never', 'when_risky', 'always'], hint: path === 'challenge_passwordless_policy' ? 'policy.future' : undefined })), field('monitoring_mode_enabled', 'toggle'), allowlist()] },
  {
    key: 'risk', title: 'policy.risk', hint: 'policy.riskHint',
    load: async (a, t) => ({ ...(await a.getRiskAssessmentSettings(t)), new_device: await a.getRiskNewDevice(t) }),
    save: async (a, t, p) => {
      const patch = p as { enabled?: boolean; new_device?: { remember_for?: number } }
      const out: Record<string, unknown> = {}
      if (patch.enabled !== undefined) Object.assign(out, await a.updateRiskAssessmentSettings(t, { enabled: patch.enabled }))
      if (patch.new_device?.remember_for !== undefined) out.new_device = await a.updateRiskNewDevice(t, { remember_for: Number(patch.new_device.remember_for) })
      return out
    },
    fields: [enabled(), field('new_device.remember_for', 'number', { min: 1, max: 365, hint: 'policy.rememberForHint' })],
  },
  { key: 'captcha', title: 'policy.captcha', hint: 'policy.captchaHint', captcha: true, load: (a, t) => a.getCaptcha(t), save: (a, t, p) => a.updateCaptcha(t, p as CaptchaUpdate), fields: [field('active_provider_id', undefined, { options: providers }), ...['recaptcha_v2', 'recaptcha_enterprise', 'hcaptcha', 'friendly_captcha', 'arkose'].flatMap(provider => [field(provider + '.site_key', undefined, { required: true }), ...(provider === 'recaptcha_enterprise' ? [field(provider + '.project_id', undefined, { required: true })] : []), field(provider + (provider === 'recaptcha_enterprise' ? '.api_key' : '.secret'), 'password', { hint: 'policy.secretHint', required: true })]), field('arkose.client_subdomain', undefined, { hint: 'policy.future' }), field('arkose.verify_subdomain', undefined, { hint: 'policy.future' }), field('arkose.fail_open', 'toggle', { hint: 'policy.future' })] },
]
