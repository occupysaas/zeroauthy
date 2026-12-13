<script setup lang="ts">
import Spinner from '../../ui/Spinner.vue'
import { ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { useRouter } from 'vue-router'
import { ApiError } from '../../api/client'
import { errorMessage } from '../../context'
import { useActionContext } from '../actions/context'
import { unevaluable } from './acl'
import Banner from '../../ui/Banner.vue'
import Button from '../../ui/Button.vue'
import Field from '../../ui/Field.vue'
import RouteModal from '../../ui/RouteModal.vue'
const { t } = useI18n(), router = useRouter(), { api, tenant, key, capture, current } = useActionContext()
const starter = '{\n  "action": { "block": true },\n  "scope": "tenant",\n  "match": { "ipv4_cidrs": ["198.51.100.0/24"] }\n}'
const description = ref(''), active = ref(true), priority = ref(50), rule = ref(starter), editing = ref(false)
const busy = ref(false), loaded = ref(false), error = ref(''), missing = ref(false), notice = ref(''), warn = ref<string[]>([])
let sequence = 0
async function load() {
 const c = capture(), seq = ++sequence
 loaded.value = false; error.value = ''; missing.value = false; notice.value = ''; warn.value = []
 description.value = ''; active.value = true; priority.value = 50; rule.value = starter; editing.value = false
 if(!c) return
 if(!c.id) { loaded.value = true; return }
 busy.value = true
 try {
  const a = await api.getNetworkAcl(c.tenant, c.id)
  if(current(c) && seq === sequence) { description.value = a.description; active.value = a.active; priority.value = a.priority; rule.value = JSON.stringify(a.rule, null, 2); warn.value = unevaluable(a.rule); editing.value = true; loaded.value = true }
 } catch(e) { if(current(c) && seq === sequence) { missing.value = e instanceof ApiError && e.status === 501; error.value = missing.value ? '' : errorMessage(e) } }
 finally { if(current(c) && seq === sequence) busy.value = false }
}
watch(key, load, { immediate: true })
async function save() {
 const c = capture(), seq = sequence; if(!c || busy.value || !loaded.value) return
 error.value = ''; notice.value = ''
 if(!description.value.trim()) { error.value = t('acl.descriptionRequired'); return }
 let parsed: unknown
 try { parsed = JSON.parse(rule.value) } catch { error.value = t('acl.jsonInvalid'); return }
 if(!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) { error.value = t('acl.jsonObject'); return }
 const body = { description: description.value, active: active.value, priority: Number(priority.value), rule: parsed }
 busy.value = true
 try {
  if(c.id) { const a = await api.replaceNetworkAcl(c.tenant, c.id, body); if(current(c) && seq === sequence) { warn.value = unevaluable(a.rule); notice.value = t('acl.saved') } }
  else { await api.createNetworkAcl(c.tenant, body); if(current(c) && seq === sequence) await router.push({ name: 'network-acls', params: { tenant: c.tenant.name } }) }
 } catch(e) { if(current(c) && seq === sequence) error.value = errorMessage(e) }
 finally { if(current(c) && seq === sequence) busy.value = false }
}
</script>
<template>
 <RouteModal v-if="tenant" v-slot="{ close }" :title="editing ? t('acl.edit') : t('acl.create')" back="network-acls">
  <div class="stack">
   <Banner v-if="missing" kind="warn">{{ t('acl.unavailable') }}</Banner><Banner v-else-if="error" kind="error">{{ error }}</Banner><Banner v-if="notice">{{ notice }}</Banner>
   <Banner v-if="warn.length" kind="warn" data-testid="never-matches">{{ t('acl.neverMatches', { signals: warn.join(', ') }) }}</Banner>
   <Spinner v-if="!loaded && busy" />
   <form class="stack" data-testid="acl-form" @submit.prevent="save">
    <Field id="acl-description" :label="t('acl.description')"><input id="acl-description" v-model="description" required maxlength="255"></Field>
    <Field id="acl-priority" :label="t('acl.priority')"><input id="acl-priority" v-model.number="priority" type="number" min="1" max="100" step="1" required></Field>
    <label class="row"><input id="acl-active" v-model="active" type="checkbox"> {{ t('acl.active') }}</label>
    <Field id="acl-rule" :label="t('acl.rule')" :hint="t('acl.ruleHint')"><textarea id="acl-rule" v-model="rule" rows="12" spellcheck="false" autocomplete="off" class="mono" /></Field>
    <div class="row"><Button type="submit" variant="primary" :disabled="busy || !loaded">{{ t('acl.save') }}</Button><Button @click="close">{{ t('cancel') }}</Button></div>
   </form>
  </div>
 </RouteModal><Banner v-else kind="error">{{ t('unknownTenant') }}</Banner>
</template>
