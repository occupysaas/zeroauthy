<script setup lang="ts">
import Spinner from '../../ui/Spinner.vue'
import { TabsContent, TabsList, TabsRoot, TabsTrigger } from 'reka-ui'
import { ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import type { FlowSummary, FormSummary, VaultConnection } from '../../api/client'
import { errorMessage } from '../../context'
import { coreApps, unavailable, useFormsContext } from './shared'
import Banner from '../../ui/Banner.vue'
import Button from '../../ui/Button.vue'
import ConfirmDialog from '../../ui/ConfirmDialog.vue'
import CreateLink from '../../ui/CreateLink.vue'
import PageHeader from '../../ui/PageHeader.vue'
import { onModalClosed } from '../../ui/routeModal'
import { useTabQuery } from '../../ui/tabQuery'
const { t } = useI18n(), { api, tenant, key, capture, current } = useFormsContext({ list: true })
const forms = ref<FormSummary[]>([]), flows = ref<FlowSummary[]>([]), vault = ref<VaultConnection[]>([])
const busy = ref(false), error = ref(''), missing = ref(false), notice = ref(''), confirm = ref(false)
const deleting = ref<{ kind: 'form' | 'flow' | 'vault'; id: string; name: string }>()
const tab = useTabQuery(['forms', 'flows', 'vault'] as const, 'forms')
let sequence = 0
async function load() {
 const c = capture(), seq = ++sequence; if(!c) return
 busy.value = true; error.value = ''; missing.value = false
 try { const [a, b, v] = await Promise.all([api.listForms(c.tenant), api.listFlows(c.tenant), api.listVaultConnections(c.tenant)]); if(current(c) && seq === sequence) { forms.value = a; flows.value = b; vault.value = v } }
 catch(e) { if(current(c) && seq === sequence) { missing.value = unavailable(e); error.value = missing.value ? '' : errorMessage(e) } }
 finally { if(current(c) && seq === sequence) busy.value = false }
}
watch(key, () => { ++sequence; notice.value = ''; confirm.value = false; deleting.value = undefined; void load() }, { immediate: true })
onModalClosed(load)
function askDelete(kind: 'form' | 'flow' | 'vault', id: string, name: string) { deleting.value = { kind, id, name }; confirm.value = true }
async function remove() {
 const c = capture(), d = deleting.value, seq = sequence; if(!c || !d || busy.value) return
 busy.value = true; error.value = ''; notice.value = ''
 try {
  if(d.kind === 'form') await api.deleteForm(c.tenant, d.id); else if(d.kind === 'flow') await api.deleteFlow(c.tenant, d.id); else await api.deleteVaultConnection(c.tenant, d.id)
  if(current(c) && seq === sequence) { confirm.value = false; deleting.value = undefined; notice.value = t('forms.deleted'); busy.value = false; await load() }
 } catch(e) { if(current(c) && seq === sequence) error.value = errorMessage(e) }
 finally { if(current(c) && seq === sequence) busy.value = false }
}
</script>
<template>
 <div v-if="tenant" class="stack">
  <PageHeader :title="t('forms.title')">
   <CreateLink :to="{ name: 'form-new', params: { tenant: tenant.name } }">{{ t('forms.createForm') }}</CreateLink>
   <CreateLink :to="{ name: 'flow-new', params: { tenant: tenant.name } }">{{ t('forms.createFlow') }}</CreateLink>
   <CreateLink :to="{ name: 'vault-new', params: { tenant: tenant.name } }">{{ t('forms.createVault') }}</CreateLink>
  </PageHeader>
  <p class="muted">{{ t('forms.hint') }}</p>
  <Banner v-if="missing" kind="warn">{{ t('forms.unavailable') }}</Banner><Banner v-else-if="error" kind="error">{{ error }}</Banner><Banner v-if="notice">{{ notice }}</Banner><Spinner v-if="busy" />
  <TabsRoot v-model="tab">
   <TabsList class="tabs" :aria-label="t('forms.title')">
    <TabsTrigger class="tab" value="forms">{{ t('forms.forms') }}</TabsTrigger>
    <TabsTrigger class="tab" value="flows">{{ t('forms.flows') }}</TabsTrigger>
    <TabsTrigger class="tab" value="vault">{{ t('forms.vault') }}</TabsTrigger>
   </TabsList>
  <TabsContent value="forms" class="stack">
   <table class="data"><thead><tr><th scope="col">{{ t('forms.name') }}</th><th scope="col">{{ t('forms.id') }}</th><th scope="col">{{ t('forms.updated') }}</th><th scope="col">{{ t('forms.controls') }}</th></tr></thead><tbody>
   <tr v-for="f in forms" :key="f.id"><td><RouterLink :to="{ name: 'form-edit', params: { tenant: tenant.name, id: f.id } }">{{ f.name }}</RouterLink></td><td><code>{{ f.id }}</code></td><td>{{ f.updated_at }}</td><td><Button variant="danger" :disabled="busy" @click="askDelete('form', f.id, f.name)">{{ t('forms.delete') }}</Button></td></tr>
   <tr v-if="!forms.length && !busy && !missing"><td colspan="4">{{ t('forms.noForms') }}</td></tr></tbody></table></TabsContent>
  <TabsContent value="flows" class="stack">
   <table class="data"><thead><tr><th scope="col">{{ t('forms.name') }}</th><th scope="col">{{ t('forms.id') }}</th><th scope="col">{{ t('forms.executed') }}</th><th scope="col">{{ t('forms.controls') }}</th></tr></thead><tbody>
   <tr v-for="f in flows" :key="f.id"><td><RouterLink :to="{ name: 'flow-edit', params: { tenant: tenant.name, id: f.id } }">{{ f.name }}</RouterLink></td><td><code>{{ f.id }}</code></td><td>{{ f.executed_at ?? t('forms.never') }}</td><td><Button variant="danger" :disabled="busy" @click="askDelete('flow', f.id, f.name)">{{ t('forms.delete') }}</Button></td></tr>
   <tr v-if="!flows.length && !busy && !missing"><td colspan="4">{{ t('forms.noFlows') }}</td></tr></tbody></table></TabsContent>
  <TabsContent value="vault" class="stack">
   <table class="data"><thead><tr><th scope="col">{{ t('forms.name') }}</th><th scope="col">{{ t('forms.app') }}</th><th scope="col">{{ t('forms.ready') }}</th><th scope="col">{{ t('forms.controls') }}</th></tr></thead><tbody>
   <tr v-for="v in vault" :key="v.id"><td><RouterLink :to="{ name: 'vault-edit', params: { tenant: tenant.name, id: v.id } }">{{ v.name }}</RouterLink></td><td>{{ v.app_id }}<span v-if="!coreApps.includes(v.app_id)" class="muted"> · {{ t('forms.storedOnly') }}</span></td><td>{{ v.ready ? t('forms.yes') : t('forms.no') }}</td><td><Button variant="danger" :disabled="busy" @click="askDelete('vault', v.id, v.name)">{{ t('forms.delete') }}</Button></td></tr>
   <tr v-if="!vault.length && !busy && !missing"><td colspan="4">{{ t('forms.noVault') }}</td></tr></tbody></table></TabsContent></TabsRoot>
  <ConfirmDialog v-model:open="confirm" :title="t('forms.deleteTitle', { name: deleting?.name ?? '' })" :description="t('forms.deleteHint')" :confirm-label="t('forms.delete')" :busy="busy" :error="error" @confirm="remove" />
 <RouterView />
 </div><Banner v-else kind="error">{{ t('unknownTenant') }}</Banner>
</template>
