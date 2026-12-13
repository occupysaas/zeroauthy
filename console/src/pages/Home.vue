<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { errorMessage } from '../context'
import type { LogStat } from '../api/client'
import { unavailable, useMonitoringContext } from './logs/shared'
import DailyActivity from './logs/DailyActivity.vue'
import { useI18n } from 'vue-i18n'
import { changelogURL, docURL, homeLinks, product, serverVersion } from '../links'
import Banner from '../ui/Banner.vue'
import LoadingRegion from '../ui/LoadingRegion.vue'
import Spinner from '../ui/Spinner.vue'
import UpdateBanner from './UpdateBanner.vue'
import CopyButton from '../ui/CopyButton.vue'
import DomainStatusIcon from '../tenants/DomainStatusIcon.vue'
import { useDomainStatus } from '../tenants/useDomainStatus'

const { t } = useI18n()

const { api, tenant, key, capture, current } = useMonitoringContext()
const stats = ref<LogStat[]>([]), active = ref<number>(), statsError = ref(''), activeError = ref(''), missing = ref(false)
const count = ref<number | null>(null)
const countError = ref('')
const statsLoading = ref(true), activeLoading = ref(true)

const domainStatus = useDomainStatus(computed(() => tenant.value?.name))
// Until the first answer, list the tenant's host and domains unchecked.
const domainRows = computed(() => {
  if (domainStatus.domains.value.length) return domainStatus.domains.value
  const t = tenant.value
  if (!t) return []
  return [...new Set([t.host, ...t.domains])].map((domain) => ({ domain, ok: false, implicit: false, reason: undefined }))
})
// The status check is offered only while a domain does not work.
const domainsBroken = computed(() => !!domainStatus.error.value || domainStatus.domains.value.some((d) => !d.ok))
const discovery = computed(() => (tenant.value ? 'https://' + tenant.value.host + '/.well-known/openid-configuration' : ''))

watch(key, async () => {
  const c = capture()
  count.value = null; countError.value = ''; stats.value = []; statsLoading.value = true; activeLoading.value = true; active.value = undefined; statsError.value = ''; activeError.value = ''; missing.value = false
  if (!c) { statsLoading.value = false; activeLoading.value = false; return }
  const to = new Date(); const from = new Date(Date.UTC(to.getUTCFullYear(), to.getUTCMonth(), to.getUTCDate() - 29))
  const date = (d: Date) => d.toISOString().slice(0, 10).replaceAll('-', '')
  await Promise.allSettled([
    (async () => { try { const r = await api.listClients(c.tenant, { page: 0, per_page: 1 }); if(current(c)) count.value = r.total } catch(e) { if(current(c)) countError.value = errorMessage(e) } })(),
    (async () => { try { const r = await api.dailyStats(c.tenant, { from: date(from), to: date(to) }); if(current(c)) stats.value = Array.isArray(r) ? r : [] } catch(e) { if(current(c)) { if(unavailable(e)) missing.value = true; else statsError.value = errorMessage(e) } } finally { if(current(c)) statsLoading.value = false } })(),
    (async () => { try { const r = await api.activeUsers(c.tenant); if(current(c)) active.value = r } catch(e) { if(current(c)) { if(unavailable(e)) missing.value = true; else activeError.value = errorMessage(e) } } finally { if(current(c)) activeLoading.value = false } })(),
  ])
}, { immediate: true })
</script>

<template>
  <Banner v-if="!tenant" kind="error">{{ t('unknownTenant') }}</Banner>
  <template v-else>
    <h1>{{ tenant.reserved ? t('tenantAdmin.adminTenant') : tenant.friendly_name || tenant.name }}</h1>
    <Banner v-if="tenant.reserved" data-testid="admin-banner">{{ t('tenantAdmin.adminBanner') }}</Banner>
    <UpdateBanner />
    <Banner v-if="tenant.seeded" kind="warn">{{ t('seededBanner') }}</Banner>
    <section class="card stack" aria-labelledby="home-tenant">
      <h2 id="home-tenant" class="visually-hidden">{{ t('tenant') }}</h2>
      <dl class="m-0 grid grid-cols-[max-content_1fr] gap-x-6 gap-y-2 max-md:grid-cols-1">
        <dt class="font-bold text-muted">{{ t('domains') }}</dt>
        <dd class="m-0 stack gap-1" data-testid="home-domains">
          <div v-for="d in domainRows" :key="d.domain" class="row items-center gap-2">
            <DomainStatusIcon v-if="domainStatus.domains.value.length || domainStatus.checking.value" :domain="d.domain" :ok="d.ok" :reason="d.reason" :target="domainStatus.target.value" :managed="domainStatus.managed.value" :checking="domainStatus.checking.value" />
            <code>{{ d.domain }}</code>
            <CopyButton :value="d.domain" :label="t('domain')" />
          </div>
          <p v-if="domainStatus.error.value" class="muted m-0 text-sm">{{ t('tenantAdmin.statusUnavailable') }}</p>
          <div v-if="domainsBroken"><button type="button" class="cursor-pointer border-0 bg-transparent p-0 text-sm underline" :disabled="domainStatus.checking.value" @click="domainStatus.load(true)">{{ domainStatus.checking.value ? t('tenantAdmin.checking') : t('tenantAdmin.checkAgain') }}</button></div>
        </dd>
        <dt class="font-bold text-muted">{{ t('discoveryURL') }}</dt>
        <dd class="row m-0">
          <a :href="discovery" target="_blank" rel="noopener noreferrer" class="mono">{{ discovery }}</a>
          <CopyButton :value="discovery" :label="t('discoveryURL')" />
        </dd>
        <dt class="font-bold text-muted">{{ t('managementAPI') }}</dt>
        <dd class="row m-0">
          <code>{{ tenant.management_api_identifier }}</code>
          <CopyButton :value="tenant.management_api_identifier" :label="t('managementAPI')" />
        </dd>
      </dl>
    </section>
    <Banner v-if="missing" kind="warn">{{ t('monitor.unavailable') }}</Banner>
    <Banner v-if="statsError" kind="error">{{ statsError }}</Banner>
    <LoadingRegion v-else-if="!missing" :loading="statsLoading" class="mt-4" data-testid="daily-activity-region"><DailyActivity :stats="stats" /></LoadingRegion>
    <section v-if="!missing" class="card stack mt-4"><h2>{{ t('monitor.activeUsers') }}</h2><Banner v-if="activeError" kind="error">{{ activeError }}</Banner><div v-else data-testid="active-users-region"><Spinner v-if="activeLoading" /><strong v-else data-testid="active-users" class="text-3xl">{{ active ?? '…' }}</strong></div></section>
    <h2>{{ t('applicationCount') }}</h2>
    <p v-if="countError" class="muted" role="alert">{{ countError }}</p>
    <p v-else data-testid="app-count-region">
      <Spinner v-if="count === null" size="sm" />
      <RouterLink v-else :to="{ name: 'applications', params: { tenant: tenant.name } }">
        <i18n-t keypath="appCount" scope="global" tag="span">
          <template #count>
            <strong data-testid="app-count">{{ count ?? '…' }}</strong>
          </template>
        </i18n-t>
      </RouterLink>
    </p>
    <h2>{{ t('learnMore') }}</h2>
    <ul class="m-0 list-disc pl-6">
      <li v-for="l in homeLinks" :key="l.path">
        <a :href="docURL(l.path)" target="_blank" rel="noopener noreferrer">{{ t(l.titleKey) }}</a>
      </li>
    </ul>
    <p class="muted" data-testid="server-version">{{ t('serverVersion', { product, version: serverVersion() }) }} · <a class="underline" :href="changelogURL()" target="_blank" rel="noopener noreferrer">{{ t('changelog') }}</a></p>
  </template>
</template>
