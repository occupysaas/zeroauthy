// Constants the console shows or links to that are not translated: the
// product name and where its documentation and source live.

export const product = 'zeroauthy'
// The brand is drawn in two colours; these are its two parts.
export const productParts = ['zero', 'authy'] as const
export const sourceURL = 'https://github.com/occupysaas/zeroauthy'

// The server's build version, from the page the server serves ("1.2.3",
// "1.0.0-rc.1", or "dev" and snapshot versions for unreleased builds).
export function serverVersion(): string {
  if (typeof document === 'undefined') return 'dev'
  return document.querySelector<HTMLMetaElement>('meta[name="zeroauthy-version"]')?.content || 'dev'
}

// docsRef is the git ref docs links point at: the release's tag, or main
// for anything else (LR46-1), so a console links to the docs of its server.
export function docsRef(version = serverVersion()): string {
  const v = version.replace(/^v/, '')
  return /^\d+\.\d+\.\d+(-rc\.\d+)?$/.test(v) ? 'v' + v : 'main'
}

// docURL links a file under docs/ (with an optional #anchor).
export function docURL(path: string, version?: string): string {
  return `${sourceURL}/blob/${docsRef(version)}/docs/${path}`
}

export function docsTreeURL(version?: string): string {
  return `${sourceURL}/tree/${docsRef(version)}/docs`
}

// changelogURL links the release's CHANGELOG section (GitHub's heading
// anchor drops the brackets and dots), or Unreleased for dev builds.
export function changelogURL(version = serverVersion()): string {
  const ref = docsRef(version)
  const anchor = ref === 'main' ? 'unreleased' : ref.slice(1).replace(/\./g, '')
  return `${sourceURL}/blob/${ref}/CHANGELOG.md#${anchor}`
}

// Every docs/ path the console links to; links.test.ts checks each exists.
export const docPaths = ['management-api.md', 'console.md', 'compat/matrix.md', 'user-search.md', 'user-import.md#weak-hashes', 'encryption-keys.md', 'upgrading.md']

// Links on the Home page; titleKey is a catalog key, path is under docs/.
export const homeLinks: { titleKey: string; path: string }[] = [
  { titleKey: 'docLinks.managementAPI', path: 'management-api.md' },
  { titleKey: 'docLinks.console', path: 'console.md' },
  { titleKey: 'docLinks.compat', path: 'compat/matrix.md' },
]

// The query guide the users search box links to.
export const userSearchDocsPath = 'user-search.md'
