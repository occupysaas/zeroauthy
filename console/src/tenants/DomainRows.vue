<script setup lang="ts">
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import { useTenantsStore } from '../stores/tenants'
import { domainProblems, exampleDomain, normalizeDomain, type RowStatus } from './domains'
import DomainStatusIcon from './DomainStatusIcon.vue'

// One input per domain, each on one line with its status and a − button,
// and + to add a row. The first domain is required and has no − button, so
// one always remains: the implicit <name>.<base_domain> host when there is
// one (a fixed row), otherwise the first input. Locked rows cannot be
// removed either. Problems (not a host, listed twice, used by another
// tenant) show under their row; the server stays the authority.
const props = defineProps<{
  idPrefix: string
  name: string
  self?: string
  implicit?: string
  locked?: string[]
  status?: Record<string, RowStatus>
  target?: string
  managed?: boolean
  checking?: boolean
}>()
const rows = defineModel<string[]>({ required: true })
const { t } = useI18n()
const tenants = useTenantsStore()

const problems = computed(() => domainProblems(rows.value, tenants.list, props.self, props.implicit))
const placeholder = computed(() => exampleDomain(props.name))
const isLocked = (row: string) => !!props.locked?.includes(normalizeDomain(row))

function message(i: number): string {
  const p = problems.value[i]
  if (!p) return ''
  if (p.kind === 'taken') return t('tenantAdmin.taken', { domain: p.domain, tenant: p.tenant })
  if (p.kind === 'duplicate') return t('tenantAdmin.duplicate', { domain: p.domain })
  return t('tenantAdmin.invalid', { domain: p.domain })
}
function statusOf(row: string): RowStatus | undefined {
  return props.status?.[normalizeDomain(row)]
}
function add() {
  rows.value = [...rows.value, '']
}
// Row 0 is the required first domain unless the implicit host is.
const isFirst = (i: number) => i === 0 && !props.implicit
const removable = (i: number, row: string) => !isFirst(i) && !isLocked(row)
// Rows without a − keep its space, so the inputs line up.
const anyRemovable = computed(() => rows.value.some((row, i) => removable(i, row)))
function remove(i: number) {
  const next = rows.value.filter((_, j) => j !== i)
  rows.value = next.length || props.implicit ? next : ['']
}
</script>

<template>
  <div class="stack" role="group" :aria-label="t('tenantDomains')">
    <div v-if="implicit" class="flex items-center gap-2">
      <input :id="idPrefix + '-implicit'" :value="implicit" readonly class="min-w-0 flex-1" :aria-label="t('tenantAdmin.implicitDomain')" :title="t('tenantAdmin.implicitDomain')" />
      <span v-if="status?.[implicit] || checking" class="inline-flex shrink-0 whitespace-nowrap">
        <DomainStatusIcon :domain="implicit" :ok="status?.[implicit]?.ok" :reason="status?.[implicit]?.reason" :target="target ?? ''" :managed="managed" :checking="checking" />
      </span>
      <span v-if="anyRemovable" class="w-10 shrink-0" aria-hidden="true" />
    </div>
    <div v-for="(row, i) in rows" :key="i" class="stack gap-1">
      <div class="flex items-center gap-2">
        <input
          :id="idPrefix + '-' + i"
          v-model="rows[i]"
          type="text"
          class="min-w-0 flex-1"
          autocomplete="off"
          spellcheck="false"
          :required="isFirst(i)"
          :placeholder="placeholder"
          :title="isLocked(row) ? t('tenantAdmin.canonicalDomain') : undefined"
          :aria-label="t('tenantAdmin.domainLabel', { n: i + 1 })"
          :aria-invalid="problems[i] ? 'true' : undefined"
          :aria-describedby="problems[i] ? idPrefix + '-' + i + '-error' : undefined"
        />
        <span v-if="row.trim() && (statusOf(row) || checking)" class="inline-flex shrink-0 whitespace-nowrap">
          <DomainStatusIcon :domain="normalizeDomain(row)" :ok="statusOf(row)?.ok" :reason="statusOf(row)?.reason" :target="target ?? ''" :managed="managed" :checking="checking && !statusOf(row)" />
        </span>
        <button
          v-if="removable(i, row)"
          type="button"
          class="h-10 w-10 shrink-0 cursor-pointer rounded border border-rule bg-surface font-bold text-text hover:bg-active"
          :aria-label="t('tenantAdmin.removeDomain', { domain: row.trim() || t('tenantAdmin.domainLabel', { n: i + 1 }) })"
          @click="remove(i)"
        >−</button>
        <span v-else-if="anyRemovable" class="w-10 shrink-0" aria-hidden="true" />
      </div>
      <p v-if="problems[i]" :id="idPrefix + '-' + i + '-error'" class="m-0 text-sm text-danger">{{ message(i) }}</p>
    </div>
    <div>
      <button type="button" class="h-10 cursor-pointer rounded border border-rule bg-surface px-3 font-bold text-text hover:bg-active" :aria-label="t('tenantAdmin.addDomain')" @click="add">+ {{ t('tenantAdmin.addDomain') }}</button>
    </div>
  </div>
</template>
