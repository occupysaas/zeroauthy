<script setup lang="ts">
import Spinner from '../../ui/Spinner.vue'
import { TabsContent, TabsList, TabsRoot, TabsTrigger } from 'reka-ui'
import { ref, watch } from 'vue'
import { useRoute } from 'vue-router'
import { ApiError, type Connection } from '../../api/client'
import { errorMessage, useServices, useTenant } from '../../context'
import { useI18n } from 'vue-i18n'
import Banner from '../../ui/Banner.vue'
import RouteModal from '../../ui/RouteModal.vue'
import Button from '../../ui/Button.vue'
import { useMfaScope } from '../security/scope'
import ClientsTab from './ClientsTab.vue'
import CustomDbTab from './CustomDbTab.vue'
import DangerZone from './DangerZone.vue'
import PasswordTab from './PasswordTab.vue'
import SettingsTab from './SettingsTab.vue'

const { t, te } = useI18n()

// strategyLabel names a connection strategy; one this console does not know shows as is.
function strategyLabel(strategy: string | undefined): string {
  const s = strategy ?? ''
  return te(`conns.strategies.${s}`) ? t(`conns.strategies.${s}`) : s
}

const { api } = useServices()
const tenant = useTenant()
const route = useRoute()
// The connection is the body of the last GET or PATCH. Every save builds
// its options from it, so a save from one tab keeps what the others hold.
const connection = ref<Connection | null>(null)
const error = ref('')
const notFound = ref(false)
const tab = ref('settings')
const { key, capture, current } = useMfaScope(() => tenant.value, () => String(route.params.id ?? ''))
watch(() => route.query.tab, value => { tab.value = typeof value === 'string' && ['settings', 'password', 'customdb', 'clients', 'danger'].includes(value) ? value : 'settings' }, { immediate: true })

async function load() {
  const c = capture()
  if (!c) return
  error.value = ''
  notFound.value = false
  connection.value = null
  try {
    const result = await api.getConnection(c.tenant, c.id)
    if (current(c)) connection.value = result
  } catch (e) {
    if (!current(c)) return
    if (e instanceof ApiError && e.status === 404) notFound.value = true
    else error.value = errorMessage(e)
  }
}
watch(key, load, { immediate: true, flush: 'sync' })
</script>

<template>
  <RouteModal v-if="tenant" :title="connection?.name ?? t('conns.title')" back="connections" full>
    <Banner v-if="notFound" kind="error">{{ t('notFoundBody') }}</Banner>
    <Banner v-else-if="error" kind="error">
      {{ error }}
      <Button variant="ghost" @click="load">{{ t('retry') }}</Button>
    </Banner>
    <Spinner v-else-if="!connection" />
    <template v-else>
      <p class="muted">
        {{ strategyLabel(connection.strategy) }} · <code>{{ connection.id }}</code>
      </p>
      <Banner v-if="tenant.seeded" kind="warn">{{ t('seededBanner') }}</Banner>
      <TabsRoot v-model="tab">
        <TabsList class="tabs" :aria-label="connection.name">
          <TabsTrigger class="tab" value="settings">{{ t('conns.settings') }}</TabsTrigger>
          <TabsTrigger class="tab" value="password">{{ t('conns.password') }}</TabsTrigger>
          <TabsTrigger class="tab" value="customdb">{{ t('conns.customDb') }}</TabsTrigger>
          <TabsTrigger class="tab" value="clients">{{ t('conns.applications') }}</TabsTrigger>
          <TabsTrigger class="tab" value="danger">{{ t('conns.danger') }}</TabsTrigger>
        </TabsList>
        <TabsContent value="settings">
          <SettingsTab :tenant="tenant" :connection="connection" @saved="connection = $event" />
        </TabsContent>
        <TabsContent value="password">
          <PasswordTab :tenant="tenant" :connection="connection" @saved="connection = $event" />
        </TabsContent>
        <TabsContent value="customdb">
          <CustomDbTab :tenant="tenant" :connection="connection" @saved="connection = $event" />
        </TabsContent>
        <TabsContent value="clients">
          <ClientsTab :tenant="tenant" :connection="connection" />
        </TabsContent>
        <TabsContent value="danger">
          <DangerZone :tenant="tenant" :connection="connection" />
        </TabsContent>
      </TabsRoot>
    </template>
  </RouteModal>
</template>
