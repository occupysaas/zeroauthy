<script setup lang="ts">
import AssignmentPicker from '../roles/AssignmentPicker.vue'
import Spinner from '../../ui/Spinner.vue'
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { ApiError } from '../../api/client'
import { errorMessage, useServices, useTenant } from '../../context'
import Banner from '../../ui/Banner.vue'
import Button from '../../ui/Button.vue'
import Field from '../../ui/Field.vue'
import { contextItems, dynamicPrefixes, screens, type HeadTag, type RenderingConfig, type FilterGroup } from './rendering'
const { t } = useI18n()
const { api } = useServices()
const tenant = useTenant()
const prompt = ref('login'), screen = ref('login')
const prompts = [...new Set(screens.map(s => s.prompt))]
const choices = computed(() => screens.filter(s => s.prompt === prompt.value))
watch(prompt, () => { screen.value = choices.value[0]!.screen })
const resource = computed(() => `prompts/${encodeURIComponent(prompt.value)}/screen/${encodeURIComponent(screen.value)}/rendering`)
const empty = (): RenderingConfig => ({ rendering_mode: 'standard', head_tags: [], context_configuration: [], default_head_tags_disabled: false, use_page_template: false, filters: null })
const config = ref(empty())
const loading = ref(true), failed = ref(false), busy = ref(false), error = ref(''), status = ref('')
const errors = ref<Record<string, string>>({})
const dynamic = ref<{ prefix: string; key: string }[]>([])
const groups: FilterGroup[] = ['clients', 'organizations', 'domains']
// Keep metadata objects intact (including non-string values) until explicitly edited.
const filters = ref<Record<FilterGroup, { kind: 'id' | 'metadata'; id: string; metadata: string }[]>>({ clients: [], organizations: [], domains: [] })
let generation = 0
const disabled = computed(() => loading.value || failed.value || busy.value || !!tenant.value?.reserved)
function apply(value: Partial<RenderingConfig>) {
  config.value = { ...empty(), ...value }
  dynamic.value = config.value.context_configuration.filter(v => !contextItems.includes(v)).map(v => {
    const prefix = dynamicPrefixes.find(p => v.startsWith(p)) ?? dynamicPrefixes[0]!
    return { prefix, key: v.slice(prefix.length) }
  })
  config.value.context_configuration = config.value.context_configuration.filter(v => contextItems.includes(v))
  for (const group of groups) filters.value[group] = (value.filters?.[group] ?? []).map(v => 'id' in v ? { kind: 'id', id: v.id, metadata: '{}' } : { kind: 'metadata', id: '', metadata: JSON.stringify(v.metadata) })
}
async function load() {
  const mine = ++generation, current = tenant.value
  loading.value = true; failed.value = false; error.value = ''; status.value = ''; errors.value = {}; apply({})
  if (!current) { loading.value = false; failed.value = true; return }
  try {
    const value = await api.getBrandingResource<RenderingConfig>(current, resource.value)
    if (mine === generation) apply(value)
  } catch (e) { if (mine === generation) { failed.value = true; error.value = errorMessage(e) } }
  finally { if (mine === generation) loading.value = false }
}
watch([resource, tenant], () => { void load() }, { immediate: true })
onBeforeUnmount(() => { generation++ })
function attrs(tag: HeadTag) {
  return tag.tag === 'script' ? ['src', 'integrity', 'type', 'crossorigin'] : tag.tag === 'link' ? ['href', 'rel', 'integrity', 'as', 'crossorigin'] : ['name', 'content']
}
function changeTag(i: number) { config.value.head_tags[i]!.attributes = {} }
function mapError(message: string) {
  const head = /head tag (\d+)/i.exec(message)
  if (head) {
    const i = Number(head[1]), tag = config.value.head_tags[i]
    const attr = /SRI|integrity/i.test(message) ? 'integrity' : /HTTPS|URL/i.test(message) ? (tag?.tag === 'link' ? 'href' : 'src') : /\bas\b/.test(message) ? 'as' : /rel/.test(message) ? 'rel' : /name/.test(message) ? 'name' : /type/.test(message) ? 'type' : 'tag'
    errors.value[`head-${i}-${attr}`] = message
  } else errors.value[/context/i.test(message) ? 'context' : /filter/i.test(message) ? 'filters' : 'rendering-mode'] = message
}
function validIntegrity(value: unknown): boolean {
  if (typeof value !== 'string' || !value.trim()) return false
  return value.trim().split(/\s+/).every(part => {
    const match = /^(sha256|sha384|sha512)-([A-Za-z0-9+/]+={0,2})$/.exec(part)
    if (!match) return false
    try { return atob(match[2]!).length === ({ sha256: 32, sha384: 48, sha512: 64 }[match[1]!] ?? 0) }
    catch { return false }
  })
}
async function save() {
  if (disabled.value || !tenant.value) return
  errors.value = {}; error.value = ''; status.value = ''
  const head_tags = config.value.head_tags.map(h => ({ tag: h.tag, attributes: Object.fromEntries(Object.entries(h.attributes).filter(([, v]) => v !== '' && v !== false)) }))
  for (const [i, h] of head_tags.entries()) {
    if ((h.tag === 'script' || (h.tag === 'link' && h.attributes.rel === 'stylesheet')) && !validIntegrity(h.attributes.integrity)) errors.value[`head-${i}-integrity`] = t('rendering.sriRequired')
  }
  if (config.value.rendering_mode === 'advanced' && !head_tags.some(h => h.tag === 'script')) errors.value['rendering-mode'] = t('rendering.scriptRequired')
  const context = [...config.value.context_configuration]
  for (const row of dynamic.value) {
    if (!row.key || /[.]/.test(row.key)) errors.value.context = t('rendering.invalid')
    else context.push(row.prefix + row.key)
  }
  let selectedFilters: RenderingConfig['filters'] = null
  if (config.value.filters) {
    selectedFilters = { match_type: config.value.filters.match_type, clients: [], organizations: [], domains: [] }
    for (const group of groups) for (const row of filters.value[group]) {
      if (row.kind === 'id') {
        if (!row.id.trim()) errors.value.filters = t('rendering.invalid')
        selectedFilters[group].push({ id: row.id })
      } else {
        try {
          const metadata: unknown = JSON.parse(row.metadata)
          if (!metadata || typeof metadata !== 'object' || Array.isArray(metadata) || Object.keys(metadata).length !== 1) throw new Error()
          selectedFilters[group].push({ metadata: metadata as Record<string, unknown> })
        } catch { errors.value.filters = t('rendering.invalid') }
      }
    }
  }
  if (Object.keys(errors.value).length) return
  const body: RenderingConfig = {
    rendering_mode: config.value.rendering_mode,
    default_head_tags_disabled: config.value.default_head_tags_disabled,
    use_page_template: config.value.use_page_template,
    head_tags, context_configuration: [...new Set(context)], filters: selectedFilters,
  }
  const mine = generation, current = tenant.value, path = resource.value
  busy.value = true
  try {
    await api.writeBrandingResource(current, 'PATCH', path, body)
    if (mine === generation) status.value = t('branding.saved')
  } catch (e) {
    if (mine === generation) {
      error.value = errorMessage(e)
      if (e instanceof ApiError && e.status === 400) mapError(e.message)
    }
  } finally { busy.value = false }
}
</script>
<template>
  <section class="grid max-w-3xl gap-4 py-4">
    <h2>{{ t('rendering.title') }}</h2>
    <Field id="rendering-prompt" :label="t('branding.prompt')"><select id="rendering-prompt" v-model="prompt" :disabled="busy"><option v-for="p in prompts" :key="p">{{ p }}</option></select></Field>
    <Field id="rendering-screen" :label="t('rendering.screen')"><select id="rendering-screen" v-model="screen" :disabled="busy"><option v-for="s in choices" :key="s.screen">{{ s.screen }}</option></select></Field>
    <Banner v-if="!screens.find(s => s.screen === screen)?.served" kind="info">{{ t('rendering.stored') }}</Banner>
    <Spinner v-if="loading" />
    <Banner v-if="error" kind="error">{{ error }}</Banner>
    <Button v-if="failed" @click="load">{{ t('retry') }}</Button>
    <form class="grid gap-4" @submit.prevent="save">
      <fieldset :disabled="disabled" class="grid gap-4">
        <Field id="rendering-mode" :label="t('rendering.mode')" :error="errors['rendering-mode']"><select id="rendering-mode" v-model="config.rendering_mode" :aria-invalid="!!errors['rendering-mode']" :aria-describedby="errors['rendering-mode'] ? 'rendering-mode-error' : undefined"><option value="standard">{{ t('rendering.standard') }}</option><option value="advanced">{{ t('rendering.advanced') }}</option></select></Field>
        <label><input v-model="config.default_head_tags_disabled" type="checkbox" /> {{ t('rendering.disableHead') }}</label>
        <label><input v-model="config.use_page_template" type="checkbox" /> {{ t('rendering.template') }}</label>
        <h3>{{ t('rendering.head') }}</h3>
        <p>{{ t('rendering.sriHint') }} <code>openssl dgst -sha384 -binary app.js | openssl base64 -A</code></p>
        <fieldset v-for="(head, i) in config.head_tags" :key="i" class="grid gap-2 rounded border p-3">
          <legend>{{ t('rendering.head') }} {{ i + 1 }}</legend>
          <Field :id="`head-${i}-tag`" :label="t('rendering.tag')" :error="errors[`head-${i}-tag`]"><select :id="`head-${i}-tag`" v-model="head.tag" @change="changeTag(i)"><option>script</option><option>link</option><option>meta</option></select></Field>
          <Field v-for="attr in attrs(head)" :id="`head-${i}-${attr}`" :key="attr" :label="attr" :error="errors[`head-${i}-${attr}`]">
            <select v-if="attr === 'rel'" :id="`head-${i}-${attr}`" v-model="head.attributes[attr]"><option value=""></option><option v-for="v in ['stylesheet','preload','modulepreload','icon']" :key="v">{{ v }}</option></select>
            <input v-else :id="`head-${i}-${attr}`" v-model="head.attributes[attr]" :aria-invalid="!!errors[`head-${i}-${attr}`]" :aria-describedby="errors[`head-${i}-${attr}`] ? `head-${i}-${attr}-error` : undefined" />
          </Field>
          <template v-if="head.tag === 'script'"><label v-for="attr in ['defer', 'async']" :key="attr"><input v-model="head.attributes[attr]" type="checkbox" /> {{ attr }}</label></template>
          <Button @click="config.head_tags.splice(i, 1)">{{ t('rendering.remove') }}</Button>
        </fieldset>
        <Button data-add-tag :disabled="config.head_tags.length >= 25" @click="config.head_tags.push({ tag: 'script', attributes: {} })">{{ t('rendering.add') }}</Button>
        <fieldset id="context" class="grid gap-2"><legend>{{ t('rendering.context') }}</legend>
          <label v-for="item in contextItems" :key="item"><input v-model="config.context_configuration" type="checkbox" :value="item" /> {{ item }}</label>
          <div v-for="(row, i) in dynamic" :key="i" class="flex flex-wrap gap-2">
            <select v-model="row.prefix" :aria-label="t('rendering.context')"><option v-for="p in dynamicPrefixes" :key="p">{{ p }}</option></select>
            <input :id="`context-dynamic-${i}`" v-model="row.key" :aria-label="t('rendering.key')" />
            <Button @click="dynamic.splice(i, 1)">{{ t('rendering.remove') }}</Button>
          </div>
          <Button data-add-context @click="dynamic.push({ prefix: dynamicPrefixes[0]!, key: '' })">{{ t('rendering.add') }}</Button>
          <p v-if="errors.context" role="alert">{{ errors.context }}</p>
        </fieldset>
        <fieldset id="filters" class="grid gap-2"><legend>{{ t('rendering.filters') }}</legend>
          <label><input :checked="!!config.filters" type="checkbox" @change="config.filters = config.filters ? null : { match_type: 'includes_any', clients: [], organizations: [], domains: [] }" /> {{ t('rendering.filters') }}</label>
          <template v-if="config.filters">
            <select v-model="config.filters.match_type" :aria-label="t('rendering.match')"><option value="includes_any">{{ t('rendering.includes') }}</option><option value="excludes_any">{{ t('rendering.excludes') }}</option></select>
            <fieldset v-for="group in groups" :key="group" class="grid gap-2"><legend>{{ t(`rendering.${group}`) }}</legend>
              <div v-for="(row, i) in filters[group]" :key="i" class="grid gap-2">
                <select :id="`filter-${group}-${i}-kind`" v-model="row.kind" :aria-label="t('rendering.match')"><option value="id">ID</option><option value="metadata">metadata</option></select>
                <Field v-if="row.kind === 'id'" :id="`filter-${group}-${i}-id`" :label="t(`rendering.${group}`)"><AssignmentPicker v-if="tenant" :key="tenant.host + resource" :tenant="tenant" :disabled="disabled" allow-custom :kind="group === 'clients' ? 'application' : group === 'domains' ? 'domain' : 'organization'" :id="`filter-${group}-${i}-id`" v-model="row.id" /></Field>
                <Field v-else :id="`filter-${group}-${i}-metadata`" :label="t('rendering.metadata')"><textarea :id="`filter-${group}-${i}-metadata`" v-model="row.metadata" /></Field>
                <Button @click="filters[group].splice(i, 1)">{{ t('rendering.remove') }}</Button>
              </div>
              <Button :data-add-filter="group" @click="filters[group].push({ kind: 'id', id: '', metadata: '{}' })">{{ t('rendering.add') }}</Button>
            </fieldset>
          </template>
          <p v-if="errors.filters" role="alert">{{ errors.filters }}</p>
        </fieldset>
      </fieldset>
      <Button type="submit" :disabled="disabled">{{ t('save') }}</Button>
    </form>
    <p v-if="status" role="status">{{ status }}</p>
  </section>
</template>
