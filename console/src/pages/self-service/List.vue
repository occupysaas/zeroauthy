<script setup lang="ts">
import LoadingRegion from '../../ui/LoadingRegion.vue'
import { TabsContent, TabsList, TabsRoot, TabsTrigger } from 'reka-ui'
import { ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import type { ConnectionProfile, SelfServiceProfile } from '../../api/client'
import { errorMessage, useServices, useTenant } from '../../context'
import Banner from '../../ui/Banner.vue'
import Button from '../../ui/Button.vue'
import CreateLink from '../../ui/CreateLink.vue'
import PageHeader from '../../ui/PageHeader.vue'
import { useTabQuery } from '../../ui/tabQuery'
import { onModalClosed } from '../../ui/routeModal'
const { t } = useI18n(),
  { api } = useServices(),
  tenant = useTenant()
const profiles = ref<SelfServiceProfile[]>([]),
  connProfiles = ref<ConnectionProfile[]>([]),
  loading = ref(true),
  loaded = ref(false),
  busy = ref(false),
  error = ref('')
const tab = useTabQuery(['profiles', 'connection-profiles'] as const, 'profiles')
let seq = 0
async function load() {
  const mine = ++seq,
    tn = tenant.value
  if (!tn) return
  loading.value = true
  error.value = ''
  try {
    const [p, c] = await Promise.all([api.listSelfServiceProfiles(tn), api.listConnectionProfiles(tn)])
    if (mine !== seq) return
    profiles.value = p
    connProfiles.value = c.connection_profiles ?? []
    loaded.value = true
  } catch (e) {
    if (mine === seq) error.value = errorMessage(e)
  } finally {
    if (mine === seq) loading.value = false
  }
}
watch(tenant, () => { loaded.value = false; void load() }, { immediate: true })
onModalClosed(load)
async function run(fn: () => Promise<unknown>) {
  if (busy.value) return
  busy.value = true
  error.value = ''
  try {
    await fn()
    await load()
  } catch (e) {
    error.value = errorMessage(e)
  } finally {
    busy.value = false
  }
}
const deleteConnectionProfile = (id: string) => run(() => api.deleteConnectionProfile(tenant.value!, id))
</script>
<template>
  <div v-if="tenant" class="stack">
    <PageHeader :title="t('ssso.title')">
      <CreateLink :to="{ name: 'self-service-new', params: { tenant: tenant.name } }" :disabled="tenant.seeded">{{ t('ssso.create') }}</CreateLink>
      <CreateLink :to="{ name: 'connection-profile-new', params: { tenant: tenant.name } }" :disabled="tenant.seeded">{{ t('ssso.createConnectionProfile') }}</CreateLink>
    </PageHeader>
    <p class="muted">{{ t('ssso.intro') }}</p>
    <Banner v-if="error" kind="error">{{ error }}</Banner>
    <LoadingRegion :loading="loading" :loaded="loaded">
    <TabsRoot v-model="tab">
      <TabsList class="tabs" :aria-label="t('ssso.title')">
        <TabsTrigger class="tab" value="profiles">{{ t('ssso.profiles') }}</TabsTrigger>
        <TabsTrigger class="tab" value="connection-profiles">{{ t('ssso.connectionProfiles') }}</TabsTrigger>
      </TabsList>
      <TabsContent value="profiles" class="stack">
        <p v-if="profiles.length === 0" class="card empty">{{ t('ssso.empty') }}</p>
        <table v-else class="data">
          <thead>
            <tr>
              <th scope="col">{{ t('ssso.name') }}</th>
              <th scope="col">{{ t('ssso.strategies') }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="p in profiles" :key="p.id">
              <td>
                <RouterLink :to="{ name: 'self-service-profile', params: { tenant: tenant.name, id: p.id } }">{{ p.name }}</RouterLink>
              </td>
              <td>{{ (p.allowed_strategies ?? []).join(', ') }}</td>
            </tr>
          </tbody>
        </table>
      </TabsContent>
      <TabsContent value="connection-profiles" class="stack">
        <p v-if="connProfiles.length === 0" class="card empty">{{ t('ssso.noConnectionProfiles') }}</p>
        <table v-else class="data">
          <thead>
            <tr>
              <th scope="col">{{ t('ssso.name') }}</th>
              <th scope="col">{{ t('ssso.prefix') }}</th>
              <th scope="col"><span class="sr-only">{{ t('ssso.remove') }}</span></th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="c in connProfiles" :key="c.id">
              <td>{{ c.name }}</td>
              <td><code>{{ c.connection_name_prefix_template }}</code></td>
              <td><Button variant="danger" :disabled="busy || tenant.seeded" @click="deleteConnectionProfile(c.id!)">{{ t('ssso.remove') }}</Button></td>
            </tr>
          </tbody>
        </table>
      </TabsContent>
    </TabsRoot>
    </LoadingRegion>
    <RouterView />
  </div>
  <Banner v-else kind="error">{{ t('unknownTenant') }}</Banner>
</template>
