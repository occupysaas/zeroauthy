<script setup lang="ts">
import LoadingRegion from '../../ui/LoadingRegion.vue'
import { computed, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import type { ResourceServer } from '../../api/client'
import { errorMessage, useServices, useTenant } from '../../context'
import { useI18n } from 'vue-i18n'
import Banner from '../../ui/Banner.vue'
import { onModalClosed } from '../../ui/routeModal'
import Button from '../../ui/Button.vue'
import Tag from '../../ui/Tag.vue'
import { myAccountIdentifier, myOrgIdentifier } from './myAccount'

const { t } = useI18n()

const PER_PAGE = 20

const { api } = useServices()
const tenant = useTenant()
const route = useRoute()
const router = useRouter()

const page = computed(() => Math.max(0, Number(route.query.page ?? 0) || 0))
const servers = ref<ResourceServer[]>([])
const total = ref(0)
const loading = ref(true)
// loaded: rows for this tenant are on screen, so a reload keeps them (dimmed).
const loaded = ref(false)
let seq = 0, shownTenant = ''
const error = ref('')

async function load() {
  const tn = tenant.value
  if (!tn) return
  const mine = ++seq
  if (tn.name !== shownTenant) { loaded.value = false; shownTenant = tn.name }
  loading.value = true
  error.value = ''
  try {
    const res = await api.listResourceServers(tn, { page: page.value, per_page: PER_PAGE })
    if (mine !== seq) return
    servers.value = res.resource_servers
    total.value = res.total
    loaded.value = true
  } catch (e) {
    if (mine === seq) error.value = errorMessage(e)
  } finally {
    if (mine === seq) loading.value = false
  }
}
watch([tenant, page], load, { immediate: true })

// The My Account API is activated by creating its system API (LR42a-4).
// The My Account (Plan 42a) and My Organization (Plan 42b) APIs are
// activated by creating their system APIs.
const myAccountActive = ref<boolean | null>(null)
const myOrgActive = ref<boolean | null>(null)
const activating = ref(false)
const activateError = ref('')
async function checkMyAccount() {
  const tn = tenant.value
  myAccountActive.value = null
  myOrgActive.value = null
  if (!tn || tn.reserved || !myAccountIdentifier(tn)) return
  try {
    const all = await api.allResourceServers(tn)
    if (tenant.value?.name !== tn.name) return
    myAccountActive.value = all.some((s) => s.identifier === myAccountIdentifier(tn))
    myOrgActive.value = all.some((s) => s.identifier === myOrgIdentifier(tn))
  } catch {
    myAccountActive.value = null
  }
}
watch(tenant, checkMyAccount, { immediate: true })
async function activate(kind: 'account' | 'org') {
  const tn = tenant.value
  if (!tn || activating.value) return
  activating.value = true
  activateError.value = ''
  try {
    if (kind === 'account') {
      await api.createResourceServer(tn, { identifier: myAccountIdentifier(tn), name: 'Auth0 My Account API' })
      myAccountActive.value = true
    } else {
      await api.createResourceServer(tn, { identifier: myOrgIdentifier(tn), name: 'My Organization API' })
      myOrgActive.value = true
    }
    await load()
  } catch (e) {
    activateError.value = errorMessage(e)
  } finally {
    activating.value = false
  }
}

function goto(p: number) {
  void router.push({ query: p ? { page: String(p) } : {} })
}
const from = computed(() => (total.value === 0 ? 0 : page.value * PER_PAGE + 1))
const to = computed(() => Math.min(total.value, (page.value + 1) * PER_PAGE))
onModalClosed(load)
</script>

<template>
  <div v-if="tenant">
    <div class="row mb-4">
      <h1 class="m-0">{{ t('apis.title') }}</h1>
      <span class="flex-1" />
      <RouterLink class="create rounded border border-accent bg-accent px-3.5 py-1.5 font-bold text-accent-text no-underline hover:border-accent-hover hover:bg-accent-hover hover:text-accent-text" :to="{ name: 'api-new', params: { tenant: tenant.name } }">{{ t('apis.create') }}</RouterLink>
    </div>

    <div v-if="myAccountActive === false && !tenant.seeded" class="card stack mb-4" data-testid="my-account-card">
      <h2 class="m-0 text-[1.05rem]">{{ t('apis.myAccount.title') }}</h2>
      <p class="m-0 muted">{{ t('apis.myAccount.body') }}</p>
      <Banner v-if="activateError" kind="error">{{ activateError }}</Banner>
      <div class="row"><Button variant="primary" :disabled="activating" @click="activate('account')">{{ t('apis.myAccount.activate') }}</Button></div>
    </div>
    <div v-if="myOrgActive === false && !tenant.seeded" class="card stack mb-4" data-testid="my-org-card">
      <h2 class="m-0 text-[1.05rem]">{{ t('apis.myOrg.title') }}</h2>
      <p class="m-0 muted">{{ t('apis.myOrg.body') }}</p>
      <div class="row"><Button variant="primary" :disabled="activating" @click="activate('org')">{{ t('apis.myAccount.activate') }}</Button></div>
    </div>
    <Banner v-if="error" kind="error">
      {{ error }}
      <Button variant="ghost" @click="load">{{ t('retry') }}</Button>
    </Banner>
    <LoadingRegion v-else :loading="loading" :loaded="loaded">
      <div v-if="servers.length === 0" class="card empty [&_p]:my-1">
        <p>{{ t('apis.empty') }}</p>
        <p class="muted">{{ t('apis.emptyHint') }}</p>
      </div>
      <template v-else>
        <table class="data">
          <thead>
            <tr>
              <th scope="col">{{ t('apis.name') }}</th>
              <th scope="col">{{ t('apis.identifier') }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="s in servers" :key="s.id">
              <td>
                <RouterLink :to="{ name: 'api', params: { tenant: tenant.name, id: s.id } }">{{ s.name || t('apis.unnamed') }}</RouterLink>
                <Tag v-if="s.is_system" class="ml-2" data-testid="system-badge">{{ t('apis.system') }}</Tag>
              </td>
              <td><code>{{ s.identifier }}</code></td>
            </tr>
          </tbody>
        </table>
        <nav class="row mt-3" :aria-label="t('navPages')">
          <span class="muted" aria-live="polite">{{ t('apis.range', { from, to, total }) }}</span>
          <span class="flex-1" />
          <Button :disabled="page === 0" @click="goto(page - 1)">{{ t('apis.previous') }}</Button>
          <Button :disabled="to >= total" @click="goto(page + 1)">{{ t('apis.next') }}</Button>
        </nav>
      </template>
    </LoadingRegion>
    <RouterView />
  </div>
  <Banner v-else kind="error">{{ t('unknownTenant') }}</Banner>
</template>
