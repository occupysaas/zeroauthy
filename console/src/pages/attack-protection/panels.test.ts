import { expect, it } from 'vitest'
import en from '../../locales/en'
import { protectionPanels } from './panels'

it('labels the custom token exchange throttle stage like the live stages', () => {
  const ip = protectionPanels.find((p) => p.key === 'ip')!
  const stage = ip.fields.filter((f) => JSON.stringify(f).includes('pre-custom-token-exchange'))
  expect(stage).toHaveLength(2)
  for (const f of stage) expect(JSON.stringify(f)).not.toContain('future')
  expect(JSON.stringify(stage)).toContain('policy.capacityHint')
  expect(JSON.stringify(stage)).toContain('policy.rateHint')
  expect(en.policy.capacityHint).toBeTruthy()
})

it('loads and saves risk assessment settings across their two endpoints', async () => {
  const risk = protectionPanels.find(p => p.key === 'risk')!
  const calls: string[] = []
  const api = {
    getRiskAssessmentSettings: async () => { calls.push('get settings'); return { enabled: false } },
    getRiskNewDevice: async () => { calls.push('get new-device'); return { remember_for: 30 } },
    updateRiskAssessmentSettings: async (_t: unknown, b: { enabled: boolean }) => { calls.push('patch settings ' + b.enabled); return b },
    updateRiskNewDevice: async (_t: unknown, b: { remember_for: number }) => { calls.push('patch new-device ' + b.remember_for); return b },
  } as never
  expect(await risk.load(api, {} as never)).toEqual({ enabled: false, new_device: { remember_for: 30 } })
  expect(await risk.save(api, {} as never, { new_device: { remember_for: '90' } } as never)).toEqual({ new_device: { remember_for: 90 } })
  expect(calls).toEqual(['get settings', 'get new-device', 'patch new-device 90'])
  await risk.save(api, {} as never, { enabled: true } as never)
  expect(calls.at(-1)).toBe('patch settings true')
})
