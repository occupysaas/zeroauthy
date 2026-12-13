<script setup lang="ts">
import Spinner from '../../ui/Spinner.vue'
import { onBeforeUnmount, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import type { SystemTenant, User, UserConnectedAccount } from '../../api/client'
import { errorMessage, useServices } from '../../context'
import Banner from '../../ui/Banner.vue'
import Button from '../../ui/Button.vue'
import { formatTime } from './policy'

// The user's Token Vault connected accounts (Plan 43), read-only: the
// Management API lists them; users disconnect through the My Account API.
const { t, locale } = useI18n()
const props = defineProps<{ tenant: SystemTenant; user: User }>()
const { api } = useServices()

const TAKE = 20
const items = ref<UserConnectedAccount[]>([])
const next = ref<string | undefined>()
const loading = ref(true)
const error = ref('')
let epoch = 0
onBeforeUnmount(() => ++epoch)

async function load(more = false) {
  const mine = ++epoch
  loading.value = true
  error.value = ''
  try {
    const r = await api.listUserConnectedAccounts(props.tenant, props.user.user_id ?? '', { take: TAKE, from: more ? next.value : undefined })
    if (mine !== epoch) return
    items.value = more ? [...items.value, ...r.connected_accounts] : r.connected_accounts
    next.value = r.next
  } catch (e) {
    if (mine === epoch) error.value = errorMessage(e)
  } finally {
    if (mine === epoch) loading.value = false
  }
}
watch(() => props.tenant.host + '/' + props.user.user_id, () => { void load() }, { immediate: true })
</script>

<template>
  <section class="card stack" data-testid="connected-accounts">
    <p class="m-0 muted">{{ t('userd.connected.intro') }}</p>
    <Banner v-if="error" kind="error">{{ error }}</Banner>
    <Spinner v-else-if="loading && !items.length" />
    <p v-else-if="!loading && !items.length" class="m-0 muted">{{ t('userd.connected.empty') }}</p>
    <table v-if="items.length">
      <thead>
        <tr>
          <th>{{ t('userd.connected.connection') }}</th>
          <th>{{ t('userd.connected.strategy') }}</th>
          <th>{{ t('userd.connected.scopes') }}</th>
          <th>{{ t('userd.connected.created') }}</th>
        </tr>
      </thead>
      <tbody>
        <tr v-for="a in items" :key="a.id">
          <td>{{ a.connection }}</td>
          <td>{{ a.strategy }}</td>
          <td>{{ (a.scopes ?? []).join(' ') }}</td>
          <td>{{ formatTime(a.created_at, locale) }}</td>
        </tr>
      </tbody>
    </table>
    <div v-if="next"><Button :disabled="loading" @click="load(true)">{{ t('userd.connected.more') }}</Button></div>
  </section>
</template>
