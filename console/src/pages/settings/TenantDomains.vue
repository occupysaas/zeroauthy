<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import type { SystemTenant } from '../../api/client'
import { errorMessage, useServices } from '../../context'
import { useTenantsStore } from '../../stores/tenants'
import { cleanDomains, domainProblems, normalizeDomain } from '../../tenants/domains'
import DomainRows from '../../tenants/DomainRows.vue'
import { useDomainStatus } from '../../tenants/useDomainStatus'
import Banner from '../../ui/Banner.vue'
import Button from '../../ui/Button.vue'
import ConfirmPrompt from '../../ui/ConfirmPrompt.vue'
import { useConfirm } from '../../ui/confirm'

// The tenant's domains, edited as rows with live status. Removing a
// domain that works asks first.
const props = defineProps<{ tenant: SystemTenant }>()
const { t } = useI18n()
const { api } = useServices()
const tenants = useTenantsStore()
const confirm = useConfirm()
const status = useDomainStatus(computed(() => props.tenant.name))
const rows = ref<string[]>([])
const busy = ref(false)
const error = ref('')
const saved = ref(false)

watch(() => props.tenant.domains, (d) => { rows.value = d.length ? [...d] : [''] }, { immediate: true })

const implicit = computed(() => status.domains.value.find((d) => d.implicit)?.domain ?? '')
// Without a base domain the canonical host (the tenant's host) stays.
const locked = computed(() => (implicit.value ? [] : [normalizeDomain(props.tenant.host)]))
// Without the implicit host, the first row is the required first domain.
const invalid = computed(() => (!implicit.value && !rows.value[0]?.trim()) || domainProblems(rows.value, tenants.list, props.tenant.name, implicit.value).some(Boolean))
// The status check is offered only while a domain does not work.
const broken = computed(() => !!status.error.value || status.domains.value.some((d) => !d.ok))
const dirty = computed(() => cleanDomains(rows.value).join(' ') !== props.tenant.domains.join(' '))

async function save() {
  const next = cleanDomains(rows.value)
  const working = props.tenant.domains.filter((d) => !next.includes(d) && status.status.value[d]?.ok)
  if (working.length && !(await confirm.ask(t('tenantAdmin.removeWorking', { domains: working.join(', ') }), t('tenantAdmin.removeAndSave')))) return
  busy.value = true
  error.value = ''
  saved.value = false
  try {
    await tenants.update(api, props.tenant.name, { domains: next })
    saved.value = true
    await status.load(true)
  } catch (e) {
    error.value = errorMessage(e)
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <form class="stack mt-4" novalidate @submit.prevent="save">
    <Banner v-if="error" kind="error">{{ error }}</Banner>
    <Banner v-if="saved && !dirty">{{ t('saved') }}</Banner>
    <p v-if="status.target.value" class="muted m-0">{{ t('tenantAdmin.domainsHint', { target: status.target.value }) }}</p>
    <DomainRows
      v-model="rows"
      id-prefix="settings-domain"
      :name="tenant.name"
      :self="tenant.name"
      :implicit="implicit"
      :locked="locked"
      :status="status.status.value"
      :target="status.target.value"
      :managed="status.managed.value"
      :checking="status.checking.value"
    />
    <p v-if="status.error.value" class="muted m-0 text-sm">{{ t('tenantAdmin.statusUnavailable') }}</p>
    <div v-if="broken"><button type="button" class="cursor-pointer border-0 bg-transparent p-0 text-sm underline" :disabled="status.checking.value" @click="status.load(true)">{{ status.checking.value ? t('tenantAdmin.checking') : t('tenantAdmin.checkAgain') }}</button></div>
    <div class="row">
      <Button variant="primary" type="submit" :disabled="busy || invalid || !dirty">{{ busy ? t('saving') : t('save') }}</Button>
    </div>
    <ConfirmPrompt :prompt="confirm" />
  </form>
</template>
