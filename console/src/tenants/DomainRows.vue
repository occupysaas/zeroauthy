<script setup lang="ts">
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import { useTenantsStore } from '../stores/tenants'
import { domainProblems, exampleDomain, normalizeDomain, type RowStatus } from './domains'
import DomainStatusIcon from './DomainStatusIcon.vue'

// One input per domain with + and − buttons (at least one row). The
// implicit <name>.<base_domain> host shows as a fixed row; locked rows
// cannot be removed. Problems (not a host, listed twice, used by another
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
function remove(i: number) {
  rows.value = rows.value.length > 1 ? rows.value.filter((_, j) => j !== i) : ['']
}
</script>

<template>
  <div class="stack" role="group" :aria-label="t('tenantDomains')">
    <div v-if="implicit" class="row items-center gap-2">
      <input :id="idPrefix + '-implicit'" :value="implicit" readonly class="grow" :aria-label="t('tenantAdmin.implicitDomain')" :title="t('tenantAdmin.implicitDomain')" />
      <DomainStatusIcon v-if="status?.[implicit] || checking" :domain="implicit" :ok="status?.[implicit]?.ok" :reason="status?.[implicit]?.reason" :target="target ?? ''" :managed="managed" :checking="checking" />
      <span class="w-9" aria-hidden="true" />
    </div>
    <div v-for="(row, i) in rows" :key="i" class="stack gap-1">
      <div class="row items-center gap-2">
        <input
          :id="idPrefix + '-' + i"
          v-model="rows[i]"
          type="text"
          class="grow"
          autocomplete="off"
          spellcheck="false"
          :placeholder="placeholder"
          :aria-label="t('tenantAdmin.domainLabel', { n: i + 1 })"
          :aria-invalid="problems[i] ? 'true' : undefined"
          :aria-describedby="problems[i] ? idPrefix + '-' + i + '-error' : undefined"
        />
        <DomainStatusIcon v-if="row.trim() && (statusOf(row) || checking)" :domain="normalizeDomain(row)" :ok="statusOf(row)?.ok" :reason="statusOf(row)?.reason" :target="target ?? ''" :managed="managed" :checking="checking && !statusOf(row)" />
        <button
          type="button"
          class="h-9 w-9 shrink-0 cursor-pointer rounded border border-rule bg-surface font-bold text-text hover:bg-active disabled:cursor-not-allowed disabled:opacity-50"
          :disabled="isLocked(row) || (rows.length === 1 && !row)"
          :title="isLocked(row) ? t('tenantAdmin.canonicalDomain') : undefined"
          :aria-label="t('tenantAdmin.removeDomain', { domain: row.trim() || t('tenantAdmin.domainLabel', { n: i + 1 }) })"
          @click="remove(i)"
        >−</button>
      </div>
      <p v-if="problems[i]" :id="idPrefix + '-' + i + '-error'" class="m-0 text-sm text-danger">{{ message(i) }}</p>
    </div>
    <div>
      <button type="button" class="h-9 cursor-pointer rounded border border-rule bg-surface px-3 font-bold text-text hover:bg-active" :aria-label="t('tenantAdmin.addDomain')" @click="add">+ {{ t('tenantAdmin.addDomain') }}</button>
    </div>
  </div>
</template>
