import { existsSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'
import { changelogURL, docPaths, docURL, docsRef, docsTreeURL } from './links'

describe('docs links follow the server version (LR46-1)', () => {
  it.each([
    ['1.2.3', 'v1.2.3'],
    ['1.0.0-rc.1', 'v1.0.0-rc.1'],
    ['v2.0.0', 'v2.0.0'],
    ['dev', 'main'],
    ['0.0.0-dev.0123456789ab', 'main'],
    ['', 'main'],
    ['1.2', 'main'],
  ])('%s → %s', (version, ref) => {
    expect(docsRef(version)).toBe(ref)
    expect(docURL('console.md', version)).toBe(`https://github.com/occupysaas/zeroauthy/blob/${ref}/docs/console.md`)
    expect(docsTreeURL(version)).toBe(`https://github.com/occupysaas/zeroauthy/tree/${ref}/docs`)
  })

  it('links a release to its changelog section and dev to the unreleased one', () => {
    expect(changelogURL('1.0.0-rc.1')).toBe('https://github.com/occupysaas/zeroauthy/blob/v1.0.0-rc.1/CHANGELOG.md#100-rc1')
    expect(changelogURL('dev')).toBe('https://github.com/occupysaas/zeroauthy/blob/main/CHANGELOG.md#unreleased')
  })

  it('every linked doc exists in docs/', () => {
    const docs = join(process.cwd(), '..', 'docs') + '/' // vitest runs in console/
    expect(docPaths.length).toBeGreaterThan(3)
    for (const p of docPaths) expect({ p, exists: existsSync(docs + p.split('#')[0]) }).toEqual({ p, exists: true })
  })
})
