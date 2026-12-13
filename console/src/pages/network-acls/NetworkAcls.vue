<script setup lang="ts">
import Spinner from '../../ui/Spinner.vue'
import { computed, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { ApiError, type NetworkAcl } from '../../api/client'
import { errorMessage } from '../../context'
import { useActionContext } from '../actions/context'
import { actionOf, evaluate, unevaluable, type Outcome, type Sample } from './acl'
import Banner from '../../ui/Banner.vue'
import Button from '../../ui/Button.vue'
import ConfirmDialog from '../../ui/ConfirmDialog.vue'
import Field from '../../ui/Field.vue'
import CreateLink from '../../ui/CreateLink.vue'
import PageHeader from '../../ui/PageHeader.vue'
import { onModalClosed } from '../../ui/routeModal'
const { t } = useI18n(), { api, tenant, key, capture, current } = useActionContext({ list: true })
const acls = ref<NetworkAcl[]>([]), busy = ref(false), error = ref(''), missing = ref(false), notice = ref(''), confirm = ref(false)
const deleting = ref<NetworkAcl>()
const sample = ref<Sample>({ ip: '', host: '', userAgent: '', scope: 'authentication' }), outcome = ref<Outcome>()
const sorted = computed(() => [...acls.value].sort((a, b) => a.priority - b.priority || a.id.localeCompare(b.id)))
let sequence = 0
async function load() {
 const c = capture(), seq = ++sequence; if(!c) return
 busy.value = true; error.value = ''; missing.value = false
 try { const list = await api.listNetworkAcls(c.tenant); if(current(c) && seq === sequence) acls.value = list }
 catch(e) { if(current(c) && seq === sequence) { missing.value = e instanceof ApiError && e.status === 501; error.value = missing.value ? '' : errorMessage(e) } }
 finally { if(current(c) && seq === sequence) busy.value = false }
}
watch(key, () => { ++sequence; notice.value = ''; outcome.value = undefined; confirm.value = false; deleting.value = undefined; if(tenant.value) sample.value.host = tenant.value.name; void load() }, { immediate: true })
function askDelete(a: NetworkAcl) { deleting.value = a; confirm.value = true }
async function remove() {
 const c = capture(), d = deleting.value, seq = sequence; if(!c || !d || busy.value) return
 busy.value = true; error.value = ''; notice.value = ''
 try { await api.deleteNetworkAcl(c.tenant, d.id); if(current(c) && seq === sequence) { confirm.value = false; deleting.value = undefined; notice.value = t('acl.deleted'); busy.value = false; await load() } }
 catch(e) { if(current(c) && seq === sequence) error.value = errorMessage(e) }
 finally { if(current(c) && seq === sequence) busy.value = false }
}
onModalClosed(load)
function run() { outcome.value = evaluate(acls.value, sample.value) }
</script>
<template>
 <div v-if="tenant" class="stack">
  <PageHeader :title="t('acl.title')"><CreateLink v-if="!missing" :to="{ name: 'network-acl-new', params: { tenant: tenant.name } }" :disabled="acls.length >= 10">{{ t('acl.create') }}</CreateLink></PageHeader>
  <p class="muted">{{ t('acl.hint') }}</p>
  <Banner v-if="missing" kind="warn">{{ t('acl.unavailable') }}</Banner><Banner v-else-if="error" kind="error">{{ error }}</Banner><Banner v-if="notice">{{ notice }}</Banner>
  <Banner v-if="acls.length >= 10" kind="info">{{ t('acl.limit') }}</Banner><Spinner v-if="busy" />
  <table class="data"><thead><tr><th scope="col">{{ t('acl.priority') }}</th><th scope="col">{{ t('acl.description') }}</th><th scope="col">{{ t('acl.action') }}</th><th scope="col">{{ t('acl.scope') }}</th><th scope="col">{{ t('acl.active') }}</th><th scope="col">{{ t('acl.controls') }}</th></tr></thead><tbody>
   <tr v-for="a in sorted" :key="a.id">
    <td>{{ a.priority }}</td>
    <td><RouterLink :to="{ name: 'network-acl-edit', params: { tenant: tenant.name, id: a.id } }">{{ a.description || a.id }}</RouterLink><p v-if="unevaluable(a.rule).length" class="muted" data-testid="never-matches">{{ t('acl.neverMatches', { signals: unevaluable(a.rule).join(', ') }) }}</p></td>
    <td>{{ actionOf(a.rule) }}</td><td>{{ a.rule.scope }}</td><td>{{ a.active ? t('acl.yes') : t('acl.no') }}</td>
    <td><Button variant="danger" :disabled="busy" @click="askDelete(a)">{{ t('acl.delete') }}</Button></td>
   </tr>
   <tr v-if="!acls.length && !busy && !missing"><td colspan="6">{{ t('acl.none') }}</td></tr>
  </tbody></table>
  <section v-if="acls.length" class="stack" data-testid="acl-test">
   <h2>{{ t('acl.test') }}</h2><p class="muted">{{ t('acl.testHint') }}</p>
   <form class="stack" @submit.prevent="run">
    <Field id="acl-ip" :label="t('acl.ip')"><input id="acl-ip" v-model="sample.ip" autocomplete="off" spellcheck="false"></Field>
    <Field id="acl-host" :label="t('acl.host')"><input id="acl-host" v-model="sample.host" autocomplete="off" spellcheck="false"></Field>
    <Field id="acl-ua" :label="t('acl.userAgent')"><input id="acl-ua" v-model="sample.userAgent" autocomplete="off" spellcheck="false"></Field>
    <Field id="acl-api" :label="t('acl.api')"><select id="acl-api" v-model="sample.scope"><option value="authentication">{{ t('acl.apiAuthentication') }}</option><option value="management">{{ t('acl.apiManagement') }}</option><option value="dynamic_client_registration">{{ t('acl.apiDcr') }}</option><option value="other">{{ t('acl.apiOther') }}</option></select></Field>
    <div class="row"><Button type="submit">{{ t('acl.run') }}</Button></div>
   </form>
   <p v-if="outcome" role="status" data-testid="acl-outcome">{{ outcome.rule ? t('acl.outcome', { rule: outcome.rule, action: outcome.action }) : t('acl.outcomeNone') }}<template v-if="outcome.monitored.length"> {{ t('acl.monitoredBy', { rules: outcome.monitored.join(', ') }) }}</template></p>
  </section>
  <ConfirmDialog v-model:open="confirm" :title="t('acl.deleteTitle', { name: deleting?.description ?? '' })" :description="t('acl.deleteHint')" :confirm-label="t('acl.delete')" :busy="busy" :error="error" @confirm="remove" />
 <RouterView />
 </div><Banner v-else kind="error">{{ t('unknownTenant') }}</Banner>
</template>
