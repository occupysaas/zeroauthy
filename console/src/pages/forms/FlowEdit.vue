<script setup lang="ts">
import Spinner from '../../ui/Spinner.vue'
import { computed, nextTick, ref, shallowRef, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { useRouter } from 'vue-router'
import type { FlowDoc, FlowExecution, VaultConnection } from '../../api/client'
import { errorMessage } from '../../context'
import { storedOnly, unavailable, useFormsContext } from './shared'
import Banner from '../../ui/Banner.vue'
import Button from '../../ui/Button.vue'
import CodeBlock from '../../ui/CodeBlock.vue'
import Field from '../../ui/Field.vue'
import RouteModal from '../../ui/RouteModal.vue'
import { useUnsaved } from '../../ui/unsaved'
import FlowBuilder from './builder/FlowBuilder.vue'
import { FlowModel } from './builder/model'
import { loadCatalog, type Catalog } from './builder/schema'
import { locate, type Located } from './builder/errors'
const catalog=shallowRef<Catalog>(), model=shallowRef(new FlowModel({actions:[]})), tab=ref('builder'), connections=ref<VaultConnection[]>([]), vaultError=ref(''), vaultLoading=ref(false), execLoading=ref(false)
const canBuild=computed(()=>{const actions=model.value.doc().actions;return Array.isArray(actions)&&actions.every(a=>!!a&&typeof a==='object'&&!Array.isArray(a))})
const serverError=ref<(Located&{message:string})>()
void loadCatalog().then(c=>{catalog.value=c})
function syncModel() {if(parsed.value&&JSON.stringify(parsed.value)!==JSON.stringify(model.value.actions()))model.value=new FlowModel({actions:parsed.value})}
function syncJSON() {json.value=JSON.stringify(model.value.actions(),null,2)}
function switchTab(next:string) {if(next==='builder'){if(!parsed.value)return;syncModel()}else syncJSON();tab.value=next;void nextTick(()=>document.getElementById(`flow-${next}-tab`)?.focus())}
async function loadVault() {
 const c=capture(),seq=sequence;if(!c)return
 vaultLoading.value=true
 try {const v=await api.listVaultConnections(c.tenant);if(current(c)&&seq===sequence)connections.value=v}
 catch(e){if(current(c)&&seq===sequence)vaultError.value=errorMessage(e)}
 finally{if(current(c)&&seq===sequence)vaultLoading.value=false}
}

const { t } = useI18n(), router = useRouter(), { api, tenant, key, capture, current } = useFormsContext()
const starter = [{ id: 'store_name', type: 'FLOW', action: 'STORE_VARS', params: { vars: { full_name: '{{fields.full_name}}' } } }]
const name = ref(''), json = ref(''), busy = ref(false), loaded = ref(false), error = ref(''), missing = ref(false), notice = ref(''), flowId = ref('')
const executions = ref<FlowExecution[]>([]), next = ref<string>(), selected = ref<FlowExecution>(), execError = ref('')
let sequence = 0
const parsed = computed<unknown[] | undefined>(() => { try { const v = JSON.parse(json.value || '[]'); return Array.isArray(v) ? v : undefined } catch { return undefined } })
const vendor = computed(() => storedOnly(parsed.value))
// The builder holds the draft while it is the open tab, the JSON otherwise.
const unsaved = useUnsaved(loaded, () => JSON.stringify([name.value, tab.value === 'json' ? (parsed.value ?? json.value) : model.value.actions()]))
async function loadExecutions(from?: string) {
 const c = capture(), seq = sequence; if(!c || !c.id) return
 execError.value = ''; execLoading.value = true
 try { const r = await api.listFlowExecutions(c.tenant, c.id, from); if(current(c) && seq === sequence) { executions.value = from ? [...executions.value, ...r.executions] : r.executions; next.value = r.next } }
 catch(e) { if(current(c) && seq === sequence) execError.value = errorMessage(e) }
 finally { if(current(c) && seq === sequence) execLoading.value = false }
}
async function show(e: FlowExecution) {
 const c = capture(), seq = sequence; if(!c || !c.id) return
 try { const r = await api.getFlowExecution(c.tenant, c.id, e.id); if(current(c) && seq === sequence) selected.value = r }
 catch(err) { if(current(c) && seq === sequence) execError.value = errorMessage(err) }
}
function apply(f: FlowDoc) { name.value = f.name; flowId.value = f.id; json.value = JSON.stringify(f.actions ?? [], null, 2); syncModel() }
async function load() {
 const c = capture(), seq = ++sequence
 loaded.value = false; error.value = ''; missing.value = false; notice.value = ''; name.value = ''; flowId.value = ''; json.value = JSON.stringify(starter, null, 2); executions.value = []; next.value = undefined; selected.value = undefined; connections.value=[]; vaultError.value=''; serverError.value=undefined; syncModel()
 if(!c) return
 void loadVault()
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
 if(tab.value==='json')syncModel()
 if(!name.value.trim()) { error.value = t('forms.nameRequired'); return }
 busy.value = true
 try {
  if(c.id) { const f = await api.updateFlow(c.tenant, c.id, { name: name.value, actions: model.value.actions() }); if(current(c) && seq === sequence) { apply(f); unsaved.markClean(); notice.value = t('forms.saved') } }
  else { const f = await api.createFlow(c.tenant, { name: name.value, actions: model.value.actions() }); if(current(c) && seq === sequence) await router.push({ name: 'flow-edit', params: { tenant: c.tenant.name, id: f.id } }) }
 } catch(e) { if(current(c) && seq === sequence) {error.value=errorMessage(e);const at=locate(error.value,model.value.doc());if(at){tab.value=canBuild.value?'builder':'json';if(!canBuild.value)void nextTick(()=>document.getElementById('flow-json')?.focus());serverError.value={...at,message:error.value}}} }
 finally { if(current(c) && seq === sequence) busy.value = false }
}
</script>
<template>
 <RouteModal v-if="tenant" v-slot="{ close }" :title="flowId ? t('forms.editFlow') : t('forms.createFlow')" back="forms" :back-query="{ tab: 'flows' }" full :confirm-close="unsaved.isDirty"><div class="stack">
  <Banner v-if="missing" kind="warn">{{ t('forms.unavailable') }}</Banner><Banner v-else-if="error" kind="error">{{ error }}</Banner><Banner v-if="notice">{{ notice }}</Banner>
  <Banner v-if="vendor.length" kind="warn">{{ t('forms.vendorActions', { actions: vendor.join(', ') }) }}</Banner>
  <Spinner v-if="!loaded && !error && !missing" size="lg" />
  <form v-if="loaded" class="stack" data-testid="flow-form" @submit.prevent="save">
   <Field id="flow-name" :label="t('forms.name')"><input id="flow-name" v-model="name" required maxlength="150"></Field>
   <div class="tabs" role="tablist" :aria-label="t('forms.actions')"><button id="flow-builder-tab" class="tab" type="button" role="tab" :data-state="tab==='builder'?'active':'inactive'" :aria-selected="tab==='builder'" :tabindex="tab==='builder'?0:-1" aria-controls="flow-builder-panel" data-tab="builder" @click="switchTab('builder')" @keydown.right.prevent="switchTab('json')" @keydown.left.prevent="switchTab('json')">{{ t('forms.builder.builder') }}</button><button id="flow-json-tab" class="tab" type="button" role="tab" :data-state="tab==='json'?'active':'inactive'" :aria-selected="tab==='json'" :tabindex="tab==='json'?0:-1" aria-controls="flow-json-panel" data-tab="json" @click="switchTab('json')" @keydown.left.prevent="switchTab('builder')" @keydown.right.prevent="switchTab('builder')">{{ t('forms.builder.advanced') }}</button></div>
   <Banner v-if="vaultError" kind="error">{{ vaultError }}</Banner>
   <div :hidden="tab!=='builder'" id="flow-builder-panel" role="tabpanel" aria-labelledby="flow-builder-tab"><Spinner v-if="vaultLoading" size="sm" /><FlowBuilder v-if="catalog && canBuild" :model="model" :catalog="catalog" :connections="connections" :server-error="serverError" @change="syncJSON" /><p v-if="!canBuild">{{ t('forms.builder.structureHint') }}</p></div>
   <div :hidden="tab!=='json'" id="flow-json-panel" role="tabpanel" aria-labelledby="flow-json-tab">
   <Field id="flow-json" :label="t('forms.actions')" :hint="t('forms.actionsHint')"><textarea id="flow-json" v-model="json" @input="syncModel" rows="20" spellcheck="false" class="mono" :aria-invalid="!parsed" /></Field>
   <p v-if="!parsed" role="alert" class="error">{{ t('forms.actionsInvalid') }}</p>
   </div>
   <div class="row"><Button type="submit" variant="primary" :disabled="busy || !loaded">{{ t('forms.save') }}</Button><Button @click="close">{{ t('cancel') }}</Button></div>
  </form>
  <section v-if="flowId" class="stack" data-testid="flow-executions"><div class="row"><h2>{{ t('forms.executions') }}</h2><span class="flex-1" /><Button @click="loadExecutions()">{{ t('retry') }}</Button></div>
   <p class="muted">{{ t('forms.executionsHint') }}</p><Banner v-if="execError" kind="error">{{ execError }}</Banner><Spinner v-if="execLoading && !executions.length" />
   <table class="data"><thead><tr><th scope="col">{{ t('forms.executionId') }}</th><th scope="col">{{ t('forms.status') }}</th><th scope="col">{{ t('forms.created') }}</th><th scope="col">{{ t('forms.controls') }}</th></tr></thead><tbody>
   <tr v-for="e in executions" :key="e.id"><td><code>{{ e.id }}</code></td><td>{{ e.status }}</td><td>{{ e.created_at }}</td><td><Button @click="show(e)">{{ t('forms.viewDebug') }}</Button></td></tr>
   <tr v-if="!executions.length"><td colspan="4">{{ t('forms.noExecutions') }}</td></tr></tbody></table>
   <Button v-if="next" @click="loadExecutions(next)">{{ t('next') }}</Button>
   <div v-if="selected" class="stack"><h3>{{ t('forms.debugFor', { id: selected.id }) }}</h3><CodeBlock :title="t('forms.debug')" :code="JSON.stringify(selected.debug ?? {}, null, 2)" /></div>
  </section>
 </div></RouteModal><Banner v-else kind="error">{{ t('unknownTenant') }}</Banner>
</template>
