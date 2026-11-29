<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { useRouter } from 'vue-router'
import type { FlowDoc, FlowExecution } from '../../api/client'
import { errorMessage } from '../../context'
import { storedOnly, unavailable, useFormsContext } from './shared'
import Banner from '../../ui/Banner.vue'
import Button from '../../ui/Button.vue'
import CodeBlock from '../../ui/CodeBlock.vue'
import Field from '../../ui/Field.vue'
const { t } = useI18n(), router = useRouter(), { api, tenant, key, capture, current } = useFormsContext()
const starter = [{ id: 'store_name', type: 'FLOW', action: 'STORE_VARS', params: { vars: { full_name: '{{fields.full_name}}' } } }]
const name = ref(''), json = ref(''), busy = ref(false), loaded = ref(false), error = ref(''), missing = ref(false), notice = ref(''), flowId = ref('')
const executions = ref<FlowExecution[]>([]), next = ref<string>(), selected = ref<FlowExecution>(), execError = ref('')
let sequence = 0
const parsed = computed<unknown[] | undefined>(() => { try { const v = JSON.parse(json.value || '[]'); return Array.isArray(v) ? v : undefined } catch { return undefined } })
const vendor = computed(() => storedOnly(parsed.value))
async function loadExecutions(from?: string) {
 const c = capture(), seq = sequence; if(!c || !c.id) return
 execError.value = ''
 try { const r = await api.listFlowExecutions(c.tenant, c.id, from); if(current(c) && seq === sequence) { executions.value = from ? [...executions.value, ...r.executions] : r.executions; next.value = r.next } }
 catch(e) { if(current(c) && seq === sequence) execError.value = errorMessage(e) }
}
async function show(e: FlowExecution) {
 const c = capture(), seq = sequence; if(!c || !c.id) return
 try { const r = await api.getFlowExecution(c.tenant, c.id, e.id); if(current(c) && seq === sequence) selected.value = r }
 catch(err) { if(current(c) && seq === sequence) execError.value = errorMessage(err) }
}
function apply(f: FlowDoc) { name.value = f.name; flowId.value = f.id; json.value = JSON.stringify(f.actions ?? [], null, 2) }
async function load() {
 const c = capture(), seq = ++sequence
 loaded.value = false; error.value = ''; missing.value = false; notice.value = ''; name.value = ''; flowId.value = ''; json.value = JSON.stringify(starter, null, 2); executions.value = []; next.value = undefined; selected.value = undefined
 if(!c) return
 if(!c.id) { loaded.value = true; return }
 busy.value = true
 try { const f = await api.getFlow(c.tenant, c.id); if(current(c) && seq === sequence) { apply(f); loaded.value = true; void loadExecutions() } }
 catch(e) { if(current(c) && seq === sequence) { missing.value = unavailable(e); error.value = missing.value ? '' : errorMessage(e) } }
 finally { if(current(c) && seq === sequence) busy.value = false }
}
watch(key, load, { immediate: true })
async function save() {
 const c = capture(), seq = sequence; if(!c || busy.value || !loaded.value) return
 error.value = ''; notice.value = ''
 if(!parsed.value) { error.value = t('forms.actionsInvalid'); return }
 if(!name.value.trim()) { error.value = t('forms.nameRequired'); return }
 busy.value = true
 try {
  if(c.id) { const f = await api.updateFlow(c.tenant, c.id, { name: name.value, actions: parsed.value }); if(current(c) && seq === sequence) { apply(f); notice.value = t('forms.saved') } }
  else { const f = await api.createFlow(c.tenant, { name: name.value, actions: parsed.value }); if(current(c) && seq === sequence) await router.push({ name: 'flow-edit', params: { tenant: c.tenant.name, id: f.id } }) }
 } catch(e) { if(current(c) && seq === sequence) error.value = errorMessage(e) }
 finally { if(current(c) && seq === sequence) busy.value = false }
}
</script>
<template>
 <div v-if="tenant" class="stack">
  <RouterLink :to="{ name: 'forms', params: { tenant: tenant.name } }">{{ t('forms.back') }}</RouterLink>
  <h1>{{ flowId ? t('forms.editFlow') : t('forms.createFlow') }}</h1>
  <Banner v-if="missing" kind="warn">{{ t('forms.unavailable') }}</Banner><Banner v-else-if="error" kind="error">{{ error }}</Banner><Banner v-if="notice">{{ notice }}</Banner>
  <Banner v-if="vendor.length" kind="warn">{{ t('forms.vendorActions', { actions: vendor.join(', ') }) }}</Banner>
  <form class="stack" data-testid="flow-form" @submit.prevent="save">
   <Field id="flow-name" :label="t('forms.name')"><input id="flow-name" v-model="name" required maxlength="150"></Field>
   <Field id="flow-json" :label="t('forms.actions')" :hint="t('forms.actionsHint')"><textarea id="flow-json" v-model="json" rows="20" spellcheck="false" class="mono" :aria-invalid="!parsed" /></Field>
   <p v-if="!parsed" role="alert" class="error">{{ t('forms.actionsInvalid') }}</p>
   <div class="row"><Button type="submit" variant="primary" :disabled="busy || !loaded">{{ t('forms.save') }}</Button></div>
  </form>
  <section v-if="flowId" class="stack" data-testid="flow-executions"><div class="row"><h2>{{ t('forms.executions') }}</h2><span class="flex-1" /><Button @click="loadExecutions()">{{ t('retry') }}</Button></div>
   <p class="muted">{{ t('forms.executionsHint') }}</p><Banner v-if="execError" kind="error">{{ execError }}</Banner>
   <table class="data"><thead><tr><th scope="col">{{ t('forms.executionId') }}</th><th scope="col">{{ t('forms.status') }}</th><th scope="col">{{ t('forms.created') }}</th><th scope="col">{{ t('forms.controls') }}</th></tr></thead><tbody>
   <tr v-for="e in executions" :key="e.id"><td><code>{{ e.id }}</code></td><td>{{ e.status }}</td><td>{{ e.created_at }}</td><td><Button @click="show(e)">{{ t('forms.viewDebug') }}</Button></td></tr>
   <tr v-if="!executions.length"><td colspan="4">{{ t('forms.noExecutions') }}</td></tr></tbody></table>
   <Button v-if="next" @click="loadExecutions(next)">{{ t('next') }}</Button>
   <div v-if="selected" class="stack"><h3>{{ t('forms.debugFor', { id: selected.id }) }}</h3><CodeBlock :title="t('forms.debug')" :code="JSON.stringify(selected.debug ?? {}, null, 2)" /></div>
  </section>
 </div><Banner v-else kind="error">{{ t('unknownTenant') }}</Banner>
</template>
