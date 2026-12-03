<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import manifestJSON from '../../../../../internal/ui/assets/providers/manifest.json'

const props = defineProps<{ strategy: string; iconUrl?: string }>()
// Emit files even for small marks: the console CSP allows same-origin images.
const assets = import.meta.glob<string>('../../../../../internal/ui/assets/providers/*.svg', { eager: true, query: '?url&no-inline', import: 'default' })
const manifest: Record<string, { file?: string; alias_of?: string }> = manifestJSON
const assetURL = (file: string) => assets[`../../../../../internal/ui/assets/providers/${file}`]

// Keep both the bounded alias walk and strategy fallback identical to Go's
// providers.FileFor. Strategy input is never used directly as a file path.
function genericFile(strategy: string): string {
  switch (strategy) {
    case 'samlp': return 'generic-saml.svg'
    case 'oidc': return 'generic-oidc.svg'
    case 'adfs': case 'ad': return 'generic-directory.svg'
    default: return 'generic-oauth2.svg'
  }
}
function fileFor(strategy: string): string {
  let key = strategy
  for (let i = 0; i < Object.keys(manifest).length; i++) {
    const entry = Object.hasOwn(manifest, key) ? manifest[key] : undefined
    if (!entry) break
    if (entry.alias_of) { key = entry.alias_of; continue }
    if (entry.file) return entry.file
    break
  }
  return genericFile(strategy)
}
const resolved = computed(() => {
  if (props.iconUrl) {
    try {
      const url = new URL(props.iconUrl)
      if (url.protocol === 'https:' && url.hostname) return props.iconUrl
    } catch { /* Invalid overrides use the built-in mark. */ }
  }
  return assetURL(fileFor(props.strategy))
})
const failed = ref(0)
watch(() => [props.strategy, props.iconUrl], () => { failed.value = 0 })
const src = computed(() => failed.value === 0 ? resolved.value : assetURL(failed.value === 1 ? fileFor(props.strategy) : genericFile(props.strategy)))
// Built-in marks drawn only in black (provider-logos.test.ts keeps this in
// step with the files); the dark scheme inverts them so they stay visible.
const blackOnly = new Set(['apple.svg', 'box.svg', 'github.svg', 'okta.svg', 'twitter.svg'])
const mono = computed(() => [...blackOnly].some((f) => src.value === assetURL(f)))
function fallback() {
  // Skip directly to generic when the failed image already was the built-in.
  failed.value = src.value === assetURL(fileFor(props.strategy)) ? 2 : Math.min(2, failed.value + 1)
}
</script>

<template>
  <img :src="src" alt="" width="20" height="20" :class="['shrink-0 object-contain', { 'provider-logo-mono': mono }]" @error="fallback" />
</template>
