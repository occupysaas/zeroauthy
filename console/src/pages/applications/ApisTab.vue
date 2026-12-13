<script setup lang="ts">
import Spinner from '../../ui/Spinner.vue'
import { computed, onMounted, ref } from 'vue'
import type { Client, ClientGrant, ResourceServer, SystemTenant } from '../../api/client'
import { errorMessage, useServices } from '../../context'
import { useI18n } from 'vue-i18n'
import Banner from '../../ui/Banner.vue'
import Button from '../../ui/Button.vue'
import Field from '../../ui/Field.vue'
import GrantForm from '../apis/GrantForm.vue'
import { isMyAccount, isMyOrg, myAccountIdentifier, myOrgIdentifier } from '../apis/myAccount'
import MyOrgSection from './MyOrgSection.vue'

const { t } = useI18n()

// The APIs an application may request tokens for (its client grants),
// each with its permissions, and a way to authorize another.
const props = defineProps<{ tenant: SystemTenant; client: Client }>()
const { api } = useServices()

const servers = ref<ResourceServer[]>([])
const grants = ref<ClientGrant[]>([])
// The application's user grant for the My Account API (Plan 42a).
const userGrant = ref<ClientGrant | null>(null)
// The application's user grant for the My Organization API (Plan 42b).
const orgGrant = ref<ClientGrant | null>(null)
const loading = ref(true)
const error = ref('')
const actionError = ref('')
const chosen = ref('')
const busy = ref(false)

async function load() {
  loading.value = true
  error.value = ''
  try {
    const [s, g] = await Promise.all([api.allResourceServers(props.tenant), api.allClientGrants(props.tenant, { client_id: props.client.client_id })])
    servers.value = s
    grants.value = g.filter((x) => x.subject_type === 'client')
    userGrant.value = g.find((x) => x.subject_type === 'user' && x.audience === myAccountIdentifier(props.tenant)) ?? null
    orgGrant.value = g.find((x) => x.subject_type === 'user' && x.audience === myOrgIdentifier(props.tenant)) ?? null
  } catch (e) {
    error.value = errorMessage(e)
  } finally {
    loading.value = false
  }
}
onMounted(load)

const rows = computed(() => grants.value.map((g) => ({ grant: g, server: servers.value.find((s) => s.identifier === g.audience) })))
// The My Account API denies machine-to-machine access.
const unauthorized = computed(() => servers.value.filter((s) => !isMyAccount(props.tenant, s) && !isMyOrg(props.tenant, s) && !grants.value.some((g) => g.audience === s.identifier)))
const myOrg = computed(() => servers.value.find((s) => isMyOrg(props.tenant, s)) ?? null)
const myAccount = computed(() => servers.value.find((s) => isMyAccount(props.tenant, s)) ?? null)

async function allowUsers() {
  const api0 = myAccount.value
  if (!api0) return
  busy.value = true
  actionError.value = ''
  try {
    userGrant.value = await api.createClientGrant(props.tenant, { client_id: props.client.client_id, audience: api0.identifier, subject_type: 'user', scope: (api0.scopes ?? []).map((s) => s.value) })
  } catch (e) {
    actionError.value = errorMessage(e)
  } finally {
    busy.value = false
  }
}

async function removeUsers() {
  const g = userGrant.value
  if (!g) return
  actionError.value = ''
  try {
    await api.deleteClientGrant(props.tenant, g.id)
    userGrant.value = null
  } catch (e) {
    actionError.value = errorMessage(e)
  }
}

function label(s: ResourceServer): string {
  return s.name ? `${s.name} (${s.identifier})` : s.identifier
}

async function authorize() {
  if (!chosen.value) return
  busy.value = true
  actionError.value = ''
  try {
    const g = await api.createClientGrant(props.tenant, { client_id: props.client.client_id, audience: chosen.value, subject_type: 'client', scope: [] })
    grants.value = [...grants.value, g]
    chosen.value = ''
  } catch (e) {
    actionError.value = errorMessage(e)
  } finally {
    busy.value = false
  }
}

async function revoke(g: ClientGrant) {
  actionError.value = ''
  try {
    await api.deleteClientGrant(props.tenant, g.id)
    grants.value = grants.value.filter((x) => x.id !== g.id)
  } catch (e) {
    actionError.value = errorMessage(e)
  }
}

function replaced(g: ClientGrant) {
  grants.value = grants.value.map((x) => (x.id === g.id ? g : x))
}
</script>

<template>
  <div class="stack">
    <p class="muted">{{ t('grants.hint') }}</p>
    <Banner v-if="error" kind="error">
      {{ error }}
      <Button variant="ghost" @click="load">{{ t('retry') }}</Button>
    </Banner>
    <Spinner v-else-if="loading" />
    <template v-else>
      <Banner v-if="actionError" kind="error">{{ actionError }}</Banner>
      <div v-if="rows.length === 0" class="card"><p>{{ t('grants.empty') }}</p></div>
      <ul v-else class="stack m-0 list-none p-0">
        <li v-for="r in rows" :key="r.grant.id" class="card stack" :data-testid="'grant-' + r.grant.audience">
          <div class="row justify-between">
            <div>
              <strong v-if="r.server">
                <RouterLink :to="{ name: 'api', params: { tenant: tenant.name, id: r.server.id } }">{{ r.server.name || t('apis.unnamed') }}</RouterLink>
              </strong>
              <strong v-else>{{ t('grants.unknownApi') }}</strong>
              <code class="ml-2.5">{{ r.grant.audience }}</code>
            </div>
            <Button variant="danger" :aria-label="t('grants.revokeLabel', { audience: r.grant.audience })" @click="revoke(r.grant)">{{ t('grants.revoke') }}</Button>
          </div>
          <GrantForm v-if="r.server" :tenant="tenant" :api="r.server" :grant="r.grant" @saved="replaced" />
        </li>
      </ul>

      <section v-if="myAccount" class="card stack" data-testid="my-account-access">
        <h2 class="m-0 text-[1.05rem]">{{ t('grants.myAccount.title') }}</h2>
        <p class="m-0 muted">{{ t('grants.myAccount.hint') }}</p>
        <template v-if="userGrant">
          <GrantForm :tenant="tenant" :api="myAccount" :grant="userGrant" @saved="(g) => (userGrant = g)" />
          <div class="row"><Button variant="danger" @click="removeUsers">{{ t('grants.myAccount.remove') }}</Button></div>
        </template>
        <div v-else class="row"><Button variant="primary" :disabled="busy" @click="allowUsers">{{ t('grants.myAccount.allow') }}</Button></div>
      </section>

      <MyOrgSection v-if="myOrg" :tenant="tenant" :client="client" :api="myOrg" :grant="orgGrant" @grant="(g) => (orgGrant = g)" />

      <form class="card stack" novalidate @submit.prevent="authorize">
        <h2 class="m-0 text-[1.05rem]">{{ t('grants.authorizeAnother') }}</h2>
        <p v-if="unauthorized.length === 0" class="muted">{{ t('grants.noneLeft') }}</p>
        <template v-else>
          <Field id="grant-api" :label="t('grants.authorizeLabel')">
            <select id="grant-api" v-model="chosen">
              <option value="">{{ t('grants.choose') }}</option>
              <option v-for="s in unauthorized" :key="s.id" :value="s.identifier">{{ label(s) }}</option>
            </select>
          </Field>
          <div class="row">
            <Button variant="primary" type="submit" :disabled="busy || !chosen">{{ t('grants.authorize') }}</Button>
          </div>
        </template>
      </form>
    </template>
  </div>
</template>
