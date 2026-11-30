<script setup lang="ts">
// A property panel generated from a catalog schema (Plan 38e, design §7.3).
// It emits set(path, value) with paths relative to its root value; the
// document model applies them, so members it does not render are untouched.
// Arrays and free-form objects are edited as JSON (the step's components and
// the flow's actions have their own outline editors).
import { computed, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import Field from '../../../ui/Field.vue'
import { check, fieldsFor, rebase, variantOf, type Catalog, type Field as SchemaField } from './schema'

const props = defineProps<{ catalog: Catalog; field: SchemaField; value: unknown; idPrefix: string; serverError?: { path: string[]; message: string } }>()
const emit = defineEmits<{ set: [path: string[], value: unknown] }>()
const { t } = useI18n()

const idFor = (path: string[]) => [props.idPrefix, ...path].join('-')
function get(path: string[]): unknown {
  let v: unknown = props.value
  for (const k of path) v = v && typeof v === 'object' ? (v as Record<string, unknown>)[k] : undefined
  return v
}
const problems = computed(() => check(props.field, props.value))
function errorFor(path: string[]): string | undefined {
  if (props.serverError && props.serverError.path.join('/') === path.join('/')) return props.serverError.message
  const p = problems.value.find((x) => x.path.join('/') === path.join('/'))
  return p ? t(`forms.builder.problem.${p.key}`) : undefined
}
const nested = (f: SchemaField) => f.kind === 'object' || f.kind === 'oneOf' || f.kind === 'json' || f.kind === 'array'
const children = computed(() => (props.field.kind === 'object' ? props.field.children ?? [] : []))

const variant = computed(() => (props.field.kind === 'oneOf' && props.field.schema ? variantOf(props.catalog, props.field.schema, props.value) : undefined))
const variantField = computed(() => (variant.value ? fieldsFor(props.catalog, variant.value) : undefined))
function chooseVariant(schema: string) {
  const v = props.field.variants?.find((x) => x.schema === schema)
  if (!v) return
  const cur = (props.value && typeof props.value === 'object' ? props.value : {}) as Record<string, unknown>
  const old = props.field.variants?.find((x) => x.schema === variant.value)?.consts ?? {}
  const kept = Object.fromEntries(Object.entries(cur).filter(([k]) => !(k in old)))
  emit('set', [], { ...kept, ...v.consts })
}
const variantLabel = (consts: Record<string, string>) => Object.values(consts).join(' · ')

const jsonText = ref('')
const jsonError = ref('')
watch(() => props.value, () => { jsonText.value = JSON.stringify(props.value ?? null, null, 2) }, { immediate: true })
function commitJSON() {
  try {
    const v = JSON.parse(jsonText.value)
    jsonError.value = ''
    emit('set', [], v)
  } catch {
    jsonError.value = t('forms.builder.jsonInvalid')
  }
}
function setNumber(path: string[], raw: string) { emit('set', path, raw === '' ? undefined : Number(raw)) }
function forward(prefix: string[], path: string[], value: unknown) { emit('set', [...prefix, ...path], value) }
function selectValue(e: Event) { return (e.target as HTMLSelectElement).value }
function inputValue(e: Event) { return (e.target as HTMLInputElement).value }
function checked(e: Event) { return (e.target as HTMLInputElement).checked }
</script>

<template>
  <div class="stack">
    <template v-if="field.kind === 'oneOf'">
      <Field :id="idFor(['variant'])" :label="t('forms.builder.type')">
        <select :id="idFor(['variant'])" :value="variant ?? ''" @change="chooseVariant(selectValue($event))">
          <option value="" disabled>{{ t('forms.builder.chooseType') }}</option>
          <option v-for="v in field.variants" :key="v.schema" :value="v.schema">{{ variantLabel(v.consts) }}</option>
        </select>
      </Field>
      <SchemaForm v-if="variantField" :catalog="catalog" :field="variantField" :value="value" :id-prefix="idPrefix" @set="(p, v) => forward([], p, v)" />
    </template>
    <Field v-else-if="field.kind === 'json' || field.kind === 'array'" :id="idFor(['json'])" :label="field.label || t('forms.builder.json')" :hint="t('forms.builder.jsonHint')" :error="jsonError">
      <textarea :id="idFor(['json'])" v-model="jsonText" rows="6" spellcheck="false" :aria-describedby="idFor(['json']) + '-hint'" @change="commitJSON" />
    </Field>
    <template v-else>
      <template v-for="f in children" :key="f.path.join('/')">
        <SchemaForm v-if="nested(f)" :catalog="catalog" :field="rebase(f)" :value="get(f.path)" :id-prefix="idFor(f.path)" @set="(p, v) => forward(f.path, p, v)" />
        <p v-else-if="f.kind === 'const'" class="muted"><span class="font-bold">{{ f.label }}</span> {{ f.enum?.[0] }}</p>
        <Field v-else :id="idFor(f.path)" :label="f.label + (f.required ? ' *' : '')" :error="errorFor(f.path)">
          <select v-if="f.kind === 'enum'" :id="idFor(f.path)" :value="get(f.path) ?? ''" :aria-describedby="errorFor(f.path) ? idFor(f.path) + '-error' : undefined" @change="emit('set', f.path, selectValue($event) || undefined)">
            <option value="">—</option>
            <option v-for="o in f.enum" :key="o" :value="o">{{ o }}</option>
          </select>
          <input v-else-if="f.kind === 'boolean'" :id="idFor(f.path)" type="checkbox" :checked="get(f.path) === true" @change="emit('set', f.path, checked($event))">
          <input v-else-if="f.kind === 'number'" :id="idFor(f.path)" type="number" :min="f.min" :max="f.max" :value="get(f.path) ?? ''" :aria-describedby="errorFor(f.path) ? idFor(f.path) + '-error' : undefined" @change="setNumber(f.path, inputValue($event))">
          <input v-else :id="idFor(f.path)" type="text" :value="get(f.path) ?? ''" :aria-describedby="errorFor(f.path) ? idFor(f.path) + '-error' : undefined" @input="emit('set', f.path, inputValue($event))">
        </Field>
      </template>
    </template>
  </div>
</template>
