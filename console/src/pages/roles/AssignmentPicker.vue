<script setup lang="ts">
import { ComboboxAnchor, ComboboxContent, ComboboxInput, ComboboxItem, ComboboxPortal, ComboboxRoot, ComboboxViewport } from 'reka-ui'
import { ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import type { SystemTenant } from '../../api/client'
import { errorMessage, useServices } from '../../context'
import LoadingRegion from '../../ui/LoadingRegion.vue'
import { styleNonce } from '../../ui/styleNonce'

const props = defineProps<{ kind: 'user' | 'role'; id: string; tenant: SystemTenant; disabled: boolean; assigned: string[] }>()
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

async function lookup(text: string): Promise<Option[]> {
  if (props.kind === 'role') {
    const page = await api.listRoles(props.tenant, { name_filter: text, page: 0, per_page: 20 })
    return page.roles.map(role => ({ id: role.id, title: role.name, detail: role.description }))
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
watch([open, query], ([visible, text], _, cleanup) => {
  if (!visible) {
    query.value = ''
    loading.value = false
    if (!selected.value) results.value = []
    return
  }
  error.value = ''
  loading.value = !!text || props.kind === 'role'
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
  }, 250)
  cleanup(() => {
    stale = true
    clearTimeout(timer)
  })
})

function search(event: Event) {
  selected.value = ''
  query.value = (event.target as HTMLInputElement).value.trim()
}
function label(option: Option) {
  return [option.title, option.detail, option.id].filter(Boolean).join(' · ')
}
function display(id: string) {
  const option = results.value.find(item => item.id === id)
  return option ? label(option) : ''
}
</script>

<template>
  <ComboboxRoot v-model="selected" v-model:open="open" :open-on-click="kind === 'role'" ignore-filter :disabled="disabled" class="min-w-0">
    <ComboboxAnchor class="flex">
      <ComboboxInput :id="id" class="w-full min-w-0" :maxlength="128"
        :placeholder="kind === 'user' ? t('users.nameEmail') : t('rbac.roleSearch')" :display-value="display" autocomplete="off" spellcheck="false" @input="search" />
    </ComboboxAnchor>
    <ComboboxPortal v-if="query || kind === 'role'">
      <ComboboxContent position="popper" align="start" :side-offset="4"
        class="z-50 max-h-[min(18rem,var(--reka-combobox-content-available-height))] w-[var(--reka-combobox-trigger-width)] overflow-y-auto rounded border border-rule bg-surface text-text shadow-lg">
        <ComboboxViewport :nonce="nonce">
          <LoadingRegion :loading="loading" :loaded="results.length > 0" min-height="row" size="sm">
            <p v-if="error" class="px-3 py-2 text-danger" role="alert">{{ error }}</p>
            <p v-else-if="!results.length" class="px-3 py-2 text-muted" role="status">{{ kind === 'user' ? t('users.noMatch') : t('rbac.noMatch') }}</p>
            <ComboboxItem v-for="option in results" :key="option.id" :value="option.id"
              :disabled="loading || assigned.includes(option.id)" :text-value="label(option)"
              class="cursor-pointer px-3 py-2 wrap-anywhere data-[highlighted]:bg-active data-[disabled]:opacity-50">
              <strong>{{ option.title }}</strong>
              <div v-if="option.detail">{{ option.detail }}</div>
              <div v-if="kind === 'user' && option.title !== option.id" class="text-sm text-muted">{{ option.id }}</div>
            </ComboboxItem>
          </LoadingRegion>
        </ComboboxViewport>
      </ComboboxContent>
    </ComboboxPortal>
  </ComboboxRoot>
</template>
