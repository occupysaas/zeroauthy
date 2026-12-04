<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import type { SystemVersion } from '../api/client'
import { useServices } from '../context'
import { changelogURL, docURL, product } from '../links'
import { useTenantsStore } from '../stores/tenants'
import Banner from '../ui/Banner.vue'

// A newer zeroauthy release, for operators who can upgrade: those with
// Admin Tenant access (the reserved tenant is in their list). Failures
// show nothing; the notice is a hint, not a requirement.
const { t } = useI18n()
const { api } = useServices()
const tenants = useTenantsStore()
const version = ref<SystemVersion>()
const canUpgrade = computed(() => tenants.list.some((item) => item.reserved))
// The server keeps only https release pages; check again before linking.
const releaseURL = computed(() => (version.value?.url?.startsWith('https://') ? version.value.url : changelogURL(version.value?.latest)))

onMounted(async () => {
  if (!canUpgrade.value) return
  try {
    version.value = await api.systemVersion()
  } catch {
    version.value = undefined
  }
})
</script>

<template>
  <Banner v-if="version?.latest" data-testid="update-available">
    {{ t('updateAvailable.title', { product, latest: version.latest, current: version.current }) }}
    <a class="underline" :href="releaseURL" target="_blank" rel="noopener noreferrer">{{ t('updateAvailable.releaseNotes') }}</a>
    ·
    <a class="underline" :href="docURL('upgrading.md', version.latest)" target="_blank" rel="noopener noreferrer">{{ t('updateAvailable.howToUpgrade') }}</a>
  </Banner>
</template>
