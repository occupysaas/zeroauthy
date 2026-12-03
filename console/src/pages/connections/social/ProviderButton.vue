<script setup lang="ts">
import { useI18n } from 'vue-i18n'
import ProviderLogo from './ProviderLogo.vue'

defineProps<{ strategy: string; label: string; iconUrl?: string }>()
const { t } = useI18n()
</script>

<template>
  <div class="flex items-center justify-center gap-2 rounded border border-rule bg-surface px-3.5 py-1.5 font-sans font-bold text-text">
    <ProviderLogo :strategy="strategy" :icon-url="iconUrl" />
    <span>{{ t('social.continueWith', { name: label }) }}</span>
  </div>
</template>
