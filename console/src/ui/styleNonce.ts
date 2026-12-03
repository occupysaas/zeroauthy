// The console's CSP allows styles from 'self' plus a per-page nonce, which the
// server publishes in this meta tag. Components that inject a <style> element
// (reka-ui viewports) must carry it, or the browser blocks the style.
export function styleNonce(): string | undefined {
  return document.querySelector('meta[name="zeroauthy-preview-style-nonce"]')?.getAttribute('content') ?? undefined
}
