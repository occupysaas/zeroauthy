<script setup lang="ts">
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import { TooltipArrow, TooltipContent, TooltipPortal, TooltipProvider, TooltipRoot, TooltipTrigger } from 'reka-ui'

// A domain's probe result: a green check when it reaches the tenant, or a
// red X whose tooltip explains the CNAME record to add (and, on a hosted
// deployment, that the provider attaches the domain). The label carries
// the status too, so colour is never the only signal.
const props = defineProps<{ domain: string; ok?: boolean; reason?: string; target: string; checking?: boolean; managed?: boolean }>()
const { t } = useI18n()
const reasonText = computed(() => {
  switch (props.reason) {
    case 'dns': return t('tenantAdmin.reasons.dns')
    case 'private_address': return t('tenantAdmin.reasons.private_address')
    case 'tls': return t('tenantAdmin.reasons.tls')
    case 'timeout': return t('tenantAdmin.reasons.timeout')
    case 'unreachable': return t('tenantAdmin.reasons.unreachable')
    case 'wrong_server': return t('tenantAdmin.reasons.wrong_server')
    case 'wrong_tenant': return t('tenantAdmin.reasons.wrong_tenant')
  }
  return props.reason ?? ''
})
</script>

<template>
  <span v-if="checking" class="muted text-sm" role="status">{{ t('tenantAdmin.checking') }}</span>
  <span
    v-else-if="ok"
    class="inline-flex text-ok"
    role="img"
    :aria-label="t('tenantAdmin.working', { domain })"
    data-testid="domain-ok"
  >
    <svg width="20" height="20" viewBox="0 0 20 20" aria-hidden="true"><circle cx="10" cy="10" r="9" fill="currentColor" /><path d="M5.5 10.5l3 3 6-6.5" fill="none" stroke="var(--surface)" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" /></svg>
  </span>
  <TooltipProvider v-else :delay-duration="100">
    <TooltipRoot>
      <TooltipTrigger
        class="inline-flex cursor-help rounded-full border-0 bg-transparent p-0 text-danger"
        :aria-label="t('tenantAdmin.notWorking', { domain, reason: reasonText })"
        data-testid="domain-broken"
      >
        <svg width="20" height="20" viewBox="0 0 20 20" aria-hidden="true"><circle cx="10" cy="10" r="9" fill="currentColor" /><path d="M6.5 6.5l7 7M13.5 6.5l-7 7" fill="none" stroke="var(--surface)" stroke-width="2.2" stroke-linecap="round" /></svg>
      </TooltipTrigger>
      <TooltipPortal>
        <TooltipContent class="z-50 max-w-sm rounded border border-rule bg-surface p-3 text-sm text-text shadow" :side-offset="6" data-testid="domain-tip">
          <p class="m-0 font-bold">{{ t('tenantAdmin.notWorking', { domain, reason: reasonText }) }}</p>
          <p class="mb-0 mt-1">{{ t('tenantAdmin.cnameTip', { domain, target }) }}<template v-if="managed"> {{ t('tenantAdmin.hostingTip') }}</template></p>
          <TooltipArrow class="fill-rule" />
        </TooltipContent>
      </TooltipPortal>
    </TooltipRoot>
  </TooltipProvider>
</template>
