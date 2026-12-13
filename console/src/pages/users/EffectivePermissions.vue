<script setup lang="ts">
import Spinner from '../../ui/Spinner.vue'
import { onBeforeUnmount, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import type { EffectivePermission, EffectiveRole, ResourceServer, SystemTenant } from '../../api/client'
import { errorMessage, useServices } from '../../context'
import Banner from '../../ui/Banner.vue'
import Field from '../../ui/Field.vue'

// What the user actually holds (Plan 38d): direct and group roles, and the
// permissions a token for the chosen API carries.
const { t } = useI18n()
const props = defineProps<{ tenant: SystemTenant; userId: string }>()
const { api } = useServices()
const roles = ref<EffectiveRole[]>([]), apis = ref<ResourceServer[]>([]), audience = ref(''), perms = ref<EffectivePermission[]>([])
const error = ref(''), loading = ref(false)
let epoch = 0
onBeforeUnmount(() => ++epoch)
async function load() {
  const mine = ++epoch
  error.value = ''; loading.value = true; roles.value = []; perms.value = []
  try {
    const [r, a] = await Promise.all([api.listUserEffectiveRoles(props.tenant, props.userId), api.allResourceServers(props.tenant)])
    if (mine !== epoch) return
    roles.value = r.roles ?? []
    apis.value = a
    if (!apis.value.some(x => x.identifier === audience.value)) audience.value = apis.value[0]?.identifier ?? ''
    await loadPerms(mine)
  } catch (e) { if (mine === epoch) error.value = errorMessage(e) }
  finally { if (mine === epoch) loading.value = false }
}
async function loadPerms(mine = ++epoch) {
  if (!audience.value) { perms.value = []; return }
  try { const p = await api.listUserEffectivePermissions(props.tenant, props.userId, audience.value); if (mine === epoch) perms.value = p.permissions ?? [] }
  catch (e) { if (mine === epoch) error.value = errorMessage(e) }
}
watch(() => [props.tenant.host, props.userId], load, { immediate: true })
const sourceKeys: Record<string, string> = { direct: 'userd.effective.source.direct', groups: 'userd.effective.source.groups', roles: 'userd.effective.source.roles' }
const sourceLabel = (s: string) => (sourceKeys[s] ? t(sourceKeys[s]) : s)
</script>
<template>
  <section class="stack" aria-labelledby="effective-title" data-testid="effective">
    <h2 id="effective-title" class="m-0">{{ t('userd.effective.title') }}</h2>
    <p class="muted">{{ t('userd.effective.hint') }}</p>
    <Banner v-if="error" kind="error">{{ error }}</Banner><Spinner v-if="loading" />
    <h3 class="m-0">{{ t('userd.effective.roles') }}</h3>
    <table class="data"><thead><tr><th scope="col">{{ t('userd.effective.role') }}</th><th scope="col">{{ t('userd.effective.sources') }}</th></tr></thead><tbody>
      <tr v-for="r in roles" :key="r.id"><td>{{ r.name }} <code class="muted">{{ r.id }}</code></td><td>{{ r.sources.map(sourceLabel).join(', ') }}</td></tr>
      <tr v-if="!roles.length && !loading"><td colspan="2">{{ t('userd.effective.noRoles') }}</td></tr>
    </tbody></table>
    <Field id="effective-api" :label="t('userd.effective.api')"><select id="effective-api" v-model="audience" @change="loadPerms()"><option v-for="a in apis" :key="a.identifier" :value="a.identifier">{{ a.name }}</option></select></Field>
    <table class="data"><thead><tr><th scope="col">{{ t('userd.effective.permission') }}</th><th scope="col">{{ t('userd.effective.sources') }}</th></tr></thead><tbody>
      <tr v-for="p in perms" :key="p.permission_name"><td><code>{{ p.permission_name }}</code><span v-if="p.description" class="muted"> · {{ p.description }}</span></td><td>{{ p.sources.map(sourceLabel).join(', ') }}</td></tr>
      <tr v-if="!perms.length && !loading"><td colspan="2">{{ t('userd.effective.noPermissions') }}</td></tr>
    </tbody></table>
  </section>
</template>
