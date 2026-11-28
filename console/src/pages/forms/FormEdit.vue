<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { useRouter } from 'vue-router'
import type { FormDoc } from '../../api/client'
import { errorMessage } from '../../context'
import { parseObject, previewSteps, unavailable, useFormsContext, type PreviewStep } from './shared'
import Banner from '../../ui/Banner.vue'
import Button from '../../ui/Button.vue'
import Field from '../../ui/Field.vue'
const { t } = useI18n(), router = useRouter(), { api, tenant, key, capture, current } = useFormsContext()
const members = ['messages', 'languages', 'translations', 'nodes', 'start', 'ending', 'style']
const starter = { start: { next_node: 'step_1' }, nodes: [{ id: 'step_1', type: 'STEP', config: { next_node: '$ending', components: [{ id: 'full_name', category: 'FIELD', type: 'TEXT', label: 'Full name', required: true }, { id: 'next', category: 'BLOCK', type: 'NEXT_BUTTON', config: { text: 'Continue' } }] } }], ending: { resume_flow: true } }
const name = ref(''), json = ref(''), busy = ref(false), loaded = ref(false), error = ref(''), missing = ref(false), notice = ref(''), formId = ref(''), step = ref('')
let sequence = 0
const steps = computed<PreviewStep[]>(() => { try { return previewSteps(parseObject(json.value)) } catch { return [] } })
const shown = computed(() => steps.value.find(s => s.id === step.value) ?? steps.value[0])
const jsonError = computed(() => { try { parseObject(json.value); return '' } catch(e) { return t((e as Error).message) } })
function apply(f: FormDoc) {
 name.value = f.name; formId.value = f.id
 const body: Record<string, unknown> = {}, doc = f as unknown as Record<string, unknown>
 for(const k of members) if(doc[k] !== undefined) body[k] = doc[k]
 json.value = JSON.stringify(body, null, 2)
}
async function load() {
 const c = capture(), seq = ++sequence
 loaded.value = false; error.value = ''; missing.value = false; notice.value = ''; name.value = ''; formId.value = ''; json.value = JSON.stringify(starter, null, 2); step.value = ''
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
 try { body = parseObject(json.value) } catch(e) { error.value = t((e as Error).message); return }
 if(!name.value.trim()) { error.value = t('forms.nameRequired'); return }
 for(const k of Object.keys(body)) if(!members.includes(k)) { error.value = t('forms.unknownMember', { member: k }); return }
 busy.value = true
 try {
  if(c.id) {
   const patch: Record<string, unknown> = { name: name.value, ...body }
   for(const k of members) if(!(k in body)) patch[k] = null
   const f = await api.updateForm(c.tenant, c.id, patch); if(current(c) && seq === sequence) { apply(f); notice.value = t('forms.saved') }
  } else {
   const f = await api.createForm(c.tenant, { name: name.value, ...body }); if(current(c) && seq === sequence) await router.push({ name: 'form-edit', params: { tenant: c.tenant.name, id: f.id } })
  }
 } catch(e) { if(current(c) && seq === sequence) error.value = errorMessage(e) }
 finally { if(current(c) && seq === sequence) busy.value = false }
}
</script>
<template>
 <div v-if="tenant" class="stack">
  <RouterLink :to="{ name: 'forms', params: { tenant: tenant.name } }">{{ t('forms.back') }}</RouterLink>
  <h1>{{ formId ? t('forms.editForm') : t('forms.createForm') }}</h1>
  <p v-if="formId" class="muted">{{ t('forms.renderHint', { id: formId }) }}</p>
  <Banner v-if="missing" kind="warn">{{ t('forms.unavailable') }}</Banner><Banner v-else-if="error" kind="error">{{ error }}</Banner><Banner v-if="notice">{{ notice }}</Banner>
  <form class="stack" data-testid="form-form" @submit.prevent="save">
   <Field id="form-name" :label="t('forms.name')"><input id="form-name" v-model="name" required maxlength="150"></Field>
   <Field id="form-json" :label="t('forms.definition')" :hint="t('forms.definitionHint')"><textarea id="form-json" v-model="json" rows="22" spellcheck="false" class="mono" :aria-invalid="!!jsonError" /></Field>
   <p v-if="jsonError" role="alert" class="error">{{ jsonError }}</p>
   <div class="row"><Button type="submit" variant="primary" :disabled="busy || !loaded">{{ t('forms.save') }}</Button></div>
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
 </div><Banner v-else kind="error">{{ t('unknownTenant') }}</Banner>
</template>
