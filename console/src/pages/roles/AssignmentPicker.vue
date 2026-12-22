<script setup lang="ts">
import { ComboboxAnchor, ComboboxContent, ComboboxInput, ComboboxItem, ComboboxPortal, ComboboxRoot, ComboboxViewport } from 'reka-ui'
import { computed, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { ApiError, type Connection, type SystemTenant } from '../../api/client'
import { errorMessage, useServices } from '../../context'
import LoadingRegion from '../../ui/LoadingRegion.vue'
import { styleNonce } from '../../ui/styleNonce'

const props = defineProps<{
  kind: 'user' | 'role' | 'application' | 'connection' | 'grant' | 'domain' | 'organization'
  id: string
  tenant: SystemTenant
  disabled?: boolean
  allowCustom?: boolean
  commaSeparated?: boolean
  passwordlessConnection?: string
  assigned?: (string | undefined)[]
  connections?: Connection[]
}>()
const emit = defineEmits<{ pick: [option: Option] }>()
const selected = defineModel<string>({ required: true })
const { api } = useServices()
const { t } = useI18n()
const nonce = styleNonce()
const query = ref('')
const open = ref(false)
type Option = { id: string; title: string; detail?: string }
const results = ref<Option[]>([])
const loading = ref(false)
const error = ref('')

// Treat input as a literal prefix, including spaces in full names. Never
// interpret a pasted query as v3 operators or user-supplied wildcards.
function prefixQuery(text: string) {
  const prefix = text.replace(/[\s\\*"():[\]{}]/gu, '\\$&')
  return ['name', 'given_name', 'family_name', 'email'].map(field => field + ':' + prefix + '*').join(' OR ')
}

// The tenant lists have no name filter. Share one paginated read within
// each open menu, then match names, identifiers and details locally.
async function catalog(): Promise<Option[]> {
  const tenant = props.tenant
  if (props.kind === 'connection') {
    const connections = props.connections ?? await api.allConnections(tenant)
    return connections.map(c => ({ id: c.id, title: c.name || c.id, detail: c.strategy }))
  }
  if (props.kind === 'application') {
    const [clients, enabled] = await Promise.all([
      api.allClients(tenant),
      props.passwordlessConnection ? api.allConnectionClients(tenant, props.passwordlessConnection) : undefined,
    ])
    const allowed = enabled && new Set(enabled)
    return clients.filter(c => !allowed || (allowed.has(c.client_id) &&
      c.grant_types?.includes('http://auth0.com/oauth/grant-type/passwordless/otp'))).map(c => ({ id: c.client_id, title: c.name }))
  }
  if (props.kind === 'domain') {
    const domains = await api.listCustomDomains(tenant)
    const hosts = new Set([tenant.host, ...tenant.domains, ...domains.flatMap(d => d.domain ? [d.domain] : [])])
    return [...hosts].map(host => ({ id: host, title: host }))
  }
  const [grants, clients] = await Promise.all([api.allClientGrants(tenant, {}), api.allClients(tenant)])
  const names = new Map(clients.map(c => [c.client_id, c.name]))
  return grants.flatMap(g => g.subject_type === 'client' && g.client_id ? [{
    id: g.id,
    title: names.get(g.client_id) ?? g.client_id,
    detail: [g.audience, g.client_id, ...(g.scope ?? [])].join(' · '),
  }] : [])
}

const local = computed(() => !['role', 'user', 'organization'].includes(props.kind))
const shown = computed(() => {
  if (!local.value) return results.value
  const needle = query.value.toLowerCase()
  return results.value.filter(o => !props.assigned?.includes(o.id) && label(o).toLowerCase().includes(needle)).slice(0, 50)
})
async function lookup(text: string): Promise<Option[]> {
  if (local.value) return catalog()
  if (props.kind === 'role') {
    const page = await api.listRoles(props.tenant, { name_filter: text, page: 0, per_page: 20 })
    return page.roles.map(role => ({ id: role.id, title: role.name, detail: role.description }))
  }
  if (props.kind === 'organization') {
    const value = JSON.stringify(text)
    const op = [...text].length < 3 ? 'sw' : 'co'
    const q = text ? 'name ' + op + ' ' + value + ' or display_name ' + op + ' ' + value : ''
    try {
      const page = await api.searchOrganizations(props.tenant, q, 'scim')
      return (page.organizations ?? []).flatMap(o => o.id ? [{ id: o.id, title: o.display_name || o.name || o.id, detail: o.display_name ? o.name : undefined }] : [])
    } catch (e) {
      if (!(e instanceof ApiError) || e.status !== 501 || e.errorCode !== 'organizations_ii_unavailable') throw e
      const organizations = await api.allOrganizations(props.tenant)
      return organizations.map(o => ({ id: o.id, title: o.display_name || o.name, detail: o.display_name ? o.name : undefined }))
        .filter(o => label(o).toLowerCase().includes(text.toLowerCase())).slice(0, 50)
    }
  }
  const page = await api.listUsers(props.tenant, { q: prefixQuery(text), page: 0, per_page: 10 })
  return page.users.flatMap(user => user.user_id ? [{
    id: user.user_id,
    title: user.name || user.email || user.user_id,
    detail: user.name ? user.email : undefined,
  }] : [])
}

// Roles can be browsed before typing. User details are only requested
// after the operator enters a search term.
watch([open, () => local.value ? '' : query.value], ([visible, text], _, cleanup) => {
  if (!visible) {
    query.value = ''
    loading.value = false
    if (!selected.value) results.value = []
    return
  }
  error.value = ''
  loading.value = !!text || props.kind !== 'user'
  if (!loading.value) {
    results.value = []
    return
  }
  let stale = false
  const timer = setTimeout(async () => {
    try {
      const options = await lookup(text)
      if (!stale) results.value = options
    } catch (e) {
      if (!stale) {
        results.value = []
        error.value = errorMessage(e)
      }
    } finally {
      if (!stale) loading.value = false
    }
  }, local.value ? 0 : 250)
  cleanup(() => {
    stale = true
    clearTimeout(timer)
  })
})

function choose(id: string) {
  const option = shown.value.find(item => item.id === id)
  if (!option || loading.value || props.disabled || props.assigned?.includes(id)) return
  if (props.commaSeparated) {
    const parts = selected.value.split(',').map(part => part.trim())
    if (query.value) parts.pop()
    selected.value = [...new Set([...parts.filter(Boolean), id])].join(', ')
  } else selected.value = id
  emit('pick', option)
}
function search(event: Event) {
  const input = (event.target as HTMLInputElement).value
  selected.value = props.allowCustom ? input : ''
  query.value = (props.commaSeparated ? input.slice(input.lastIndexOf(',') + 1) : input).trim()
}
function label(option: Option) {
  return [option.title, option.detail, option.id].filter(Boolean).join(' · ')
}
function display(id: string) {
  if (props.allowCustom) return id || ''
  const option = results.value.find(item => item.id === id)
  return option ? label(option) : ''
}
</script>

<template>
  <ComboboxRoot :model-value="selected" @update:model-value="choose" v-model:open="open" :open-on-click="kind !== 'user'" ignore-filter :disabled="disabled" class="min-w-0">
    <ComboboxAnchor class="flex">
      <ComboboxInput :id="id" class="w-full min-w-0" :maxlength="allowCustom ? undefined : 128"
        :placeholder="kind === 'user' ? t('users.nameEmail') : kind === 'role' ? t('rbac.roleSearch') : undefined" :display-value="display" autocomplete="off" spellcheck="false" @input="search" />
    </ComboboxAnchor>
    <ComboboxPortal v-if="query || kind !== 'user'">
      <ComboboxContent position="popper" align="start" :side-offset="4"
        class="z-50 max-h-[min(18rem,var(--reka-combobox-content-available-height))] w-[var(--reka-combobox-trigger-width)] overflow-y-auto rounded border border-rule bg-surface text-text shadow-lg">
        <ComboboxViewport :nonce="nonce">
          <LoadingRegion :loading="loading" :loaded="results.length > 0" min-height="row" size="sm">
            <p v-if="error" class="px-3 py-2 text-danger" role="alert">{{ error }}</p>
            <p v-else-if="!shown.length" class="px-3 py-2 text-muted" role="status">{{ kind === 'user' ? t('users.noMatch') : kind === 'role' ? t('rbac.noMatch') : t('orgs.noMatch') }}</p>
            <ComboboxItem v-for="option in shown" :key="option.id" :value="option.id"
              :disabled="loading || assigned?.includes(option.id)" :text-value="label(option)"
              class="cursor-pointer px-3 py-2 wrap-anywhere data-[highlighted]:bg-active data-[disabled]:opacity-50">
              <strong>{{ option.title }}</strong>
              <div v-if="option.detail">{{ option.detail }}</div>
              <div v-if="kind !== 'role' && option.title !== option.id" class="text-sm text-muted">{{ option.id }}</div>
            </ComboboxItem>
          </LoadingRegion>
        </ComboboxViewport>
      </ComboboxContent>
    </ComboboxPortal>
  </ComboboxRoot>
</template>
