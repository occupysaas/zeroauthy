<script setup lang="ts">
import Spinner from '../../ui/Spinner.vue'
import { computed, nextTick, ref, shallowRef, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { useRouter } from 'vue-router'
import type { FormDoc } from '../../api/client'
import { errorMessage } from '../../context'
import { parseObject, previewSteps, unavailable, useFormsContext, type PreviewStep } from './shared'
import Banner from '../../ui/Banner.vue'
import Button from '../../ui/Button.vue'
import Field from '../../ui/Field.vue'
import RouteModal from '../../ui/RouteModal.vue'
import { useUnsaved } from '../../ui/unsaved'
import FormBuilder from './builder/FormBuilder.vue'
import { FormModel } from './builder/model'
import { loadCatalog, type Catalog } from './builder/schema'
import { locate, type Located } from './builder/errors'
const catalog = shallowRef<Catalog>(), model = shallowRef(new FormModel({})), tab = ref('builder')
const canBuild = computed(() => {
 const nodes=model.value.doc().nodes
 const object=(v:unknown):v is Record<string,unknown>=>!!v&&typeof v==='object'&&!Array.isArray(v)
 return nodes==null || (Array.isArray(nodes)&&nodes.every(n=>object(n)&&['components','rules'].every(k=>{const list=object(n.config)?n.config[k]:undefined;return list==null||(Array.isArray(list)&&list.every(object))})))
})
const serverError = ref<(Located & {message:string})>()
void loadCatalog().then(c=>{catalog.value=c})
function syncModel() { try { const next=parseObject(json.value); if(JSON.stringify(next)!==JSON.stringify(model.value.doc()))model.value = new FormModel(next) } catch { /* keep invalid draft in Advanced */ } }
function syncJSON() { json.value = JSON.stringify(model.value.doc(), null, 2) }
function switchTab(next:string) { if(next==='builder') { if(jsonError.value)return; syncModel() } else syncJSON(); tab.value=next; void nextTick(()=>document.getElementById(`form-${next}-tab`)?.focus()) }

const { t } = useI18n(), router = useRouter(), { api, tenant, key, capture, current } = useFormsContext()
const members = ['messages', 'languages', 'translations', 'nodes', 'start', 'ending', 'style']
const starter = { start: { next_node: 'step_1' }, nodes: [{ id: 'step_1', type: 'STEP', config: { next_node: '$ending', components: [{ id: 'full_name', category: 'FIELD', type: 'TEXT', label: 'Full name', required: true }, { id: 'next', category: 'BLOCK', type: 'NEXT_BUTTON', config: { text: 'Continue' } }] } }], ending: { resume_flow: true } }
const name = ref(''), json = ref(''), busy = ref(false), loaded = ref(false), error = ref(''), missing = ref(false), notice = ref(''), formId = ref(''), step = ref('')
let sequence = 0
// The builder holds the draft while it is the open tab, the JSON otherwise.
const unsaved = useUnsaved(loaded, () => { let doc: unknown; try { doc = tab.value === 'json' ? parseObject(json.value) : model.value.doc() } catch { doc = json.value } return JSON.stringify([name.value, doc]) })
const steps = computed<PreviewStep[]>(() => { try { return previewSteps(parseObject(json.value)) } catch { return [] } })
const shown = computed(() => steps.value.find(s => s.id === step.value) ?? steps.value[0])
const jsonError = computed(() => { try { parseObject(json.value); return '' } catch(e) { return t((e as Error).message) } })
function apply(f: FormDoc) {
 name.value = f.name; formId.value = f.id
 const body: Record<string, unknown> = {}, doc = f as unknown as Record<string, unknown>
 for(const k of Object.keys(doc)) if(!['id','name','created_at','updated_at'].includes(k) && doc[k] !== undefined) body[k] = doc[k]
 json.value = JSON.stringify(body, null, 2); syncModel()
}
async function load() {
 const c = capture(), seq = ++sequence
 loaded.value = false; error.value = ''; missing.value = false; notice.value = ''; name.value = ''; formId.value = ''; json.value = JSON.stringify(starter, null, 2); step.value = ''; syncModel(); serverError.value=undefined
 if(!c) return
 if(!c.id) { loaded.value = true; return }
 busy.value = true
 try { const f = await api.getForm(c.tenant, c.id); if(current(c) && seq === sequence) { apply(f); loaded.value = true } }
 catch(e) { if(current(c) && seq === sequence) { missing.value = unavailable(e); error.value = missing.value ? '' : errorMessage(e) } }
 finally { if(current(c) && seq === sequence) busy.value = false }
}
watch(key, load, { immediate: true })
async function save() {
 const c = capture(), seq = sequence; if(!c || busy.value || !loaded.value) return
 error.value = ''; notice.value = ''
 let body: Record<string, unknown>
 try { if(tab.value==='json') syncModel(); parseObject(json.value); body = model.value.doc() } catch(e) { error.value = t((e as Error).message); return }
 if(!name.value.trim()) { error.value = t('forms.nameRequired'); return }
 busy.value = true
 try {
  if(c.id) {
   const patch: Record<string, unknown> = { name: name.value, ...body }
   for(const k of members) if(!(k in body)) patch[k] = null
   const f = await api.updateForm(c.tenant, c.id, patch); if(current(c) && seq === sequence) { apply(f); unsaved.markClean(); notice.value = t('forms.saved') }
  } else {
   const f = await api.createForm(c.tenant, { name: name.value, ...body }); if(current(c) && seq === sequence) await router.push({ name: 'form-edit', params: { tenant: c.tenant.name, id: f.id } })
  }
 } catch(e) { if(current(c) && seq === sequence) { error.value = errorMessage(e); const at=locate(error.value,model.value.doc()); if(at) { tab.value=canBuild.value?'builder':'json'; if(!canBuild.value)void nextTick(()=>document.getElementById('form-json')?.focus()); serverError.value={...at,message:error.value} } } }
 finally { if(current(c) && seq === sequence) busy.value = false }
}
</script>
<template>
 <RouteModal v-if="tenant" v-slot="{ close }" :title="formId ? t('forms.editForm') : t('forms.createForm')" back="forms" full :confirm-close="unsaved.isDirty"><div class="stack">
  <p v-if="formId" class="muted">{{ t('forms.renderHint', { id: formId }) }}</p>
  <Banner v-if="missing" kind="warn">{{ t('forms.unavailable') }}</Banner><Banner v-else-if="error" kind="error">{{ error }}</Banner><Banner v-if="notice">{{ notice }}</Banner>
  <Spinner v-if="!loaded && !error && !missing" size="lg" />
  <form v-if="loaded" class="stack" data-testid="form-form" @submit.prevent="save">
   <Field id="form-name" :label="t('forms.name')"><input id="form-name" v-model="name" required maxlength="150"></Field>
   <div class="tabs" role="tablist" :aria-label="t('forms.definition')"><button id="form-builder-tab" class="tab" type="button" role="tab" :data-state="tab==='builder'?'active':'inactive'" :aria-selected="tab==='builder'" :tabindex="tab==='builder'?0:-1" aria-controls="form-builder-panel" data-tab="builder" @click="switchTab('builder')" @keydown.right.prevent="switchTab('json')" @keydown.left.prevent="switchTab('json')">{{ t('forms.builder.builder') }}</button><button id="form-json-tab" class="tab" type="button" role="tab" :data-state="tab==='json'?'active':'inactive'" :aria-selected="tab==='json'" :tabindex="tab==='json'?0:-1" aria-controls="form-json-panel" data-tab="json" @click="switchTab('json')" @keydown.left.prevent="switchTab('builder')" @keydown.right.prevent="switchTab('builder')">{{ t('forms.builder.advanced') }}</button></div>
   <div :hidden="tab!=='builder'" id="form-builder-panel" role="tabpanel" aria-labelledby="form-builder-tab"><FormBuilder v-if="catalog && canBuild" :model="model" :catalog="catalog" :server-error="serverError" @change="syncJSON" @select="id=>{const target=steps.find(s=>s.id===id||s.components.some(c=>c.id===id));if(target)step=target.id}" /><p v-if="!canBuild">{{ t('forms.builder.structureHint') }}</p></div>
   <div :hidden="tab!=='json'" id="form-json-panel" role="tabpanel" aria-labelledby="form-json-tab">
   <Field id="form-json" :label="t('forms.definition')" :hint="t('forms.definitionHint')"><textarea id="form-json" v-model="json" @input="syncModel" rows="22" spellcheck="false" class="mono" :aria-invalid="!!jsonError" /></Field>
   <p v-if="jsonError" role="alert" class="error">{{ jsonError }}</p>
   </div>
   <div class="row"><Button type="submit" variant="primary" :disabled="busy || !loaded">{{ t('forms.save') }}</Button><Button @click="close">{{ t('cancel') }}</Button></div>
  </form>
  <section class="stack" data-testid="form-preview"><h2>{{ t('forms.preview') }}</h2><p class="muted">{{ t('forms.previewHint') }}</p>
   <label v-if="steps.length > 1">{{ t('forms.step') }} <select v-model="step"><option v-for="s in steps" :key="s.id" :value="s.id">{{ s.id }}</option></select></label>
   <div v-if="shown" class="card stack"><template v-for="c in shown.components" :key="c.id">
    <p v-if="c.unavailable" class="muted">{{ t('forms.componentUnavailable', { type: c.type }) }}</p>
    <label v-else-if="c.category === 'FIELD'">{{ c.label || c.id }} <input disabled :placeholder="c.text" :aria-label="c.label || c.id"></label>
    <button v-else-if="c.type.endsWith('_BUTTON')" type="button" disabled>{{ c.text || c.type }}</button>
    <hr v-else-if="c.type === 'DIVIDER'">
    <p v-else>{{ c.text }}</p>
   </template></div><p v-else class="muted">{{ t('forms.noSteps') }}</p>
  </section>
 </div></RouteModal><Banner v-else kind="error">{{ t('unknownTenant') }}</Banner>
</template>
