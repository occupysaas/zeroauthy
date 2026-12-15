<script setup lang="ts">
import Spinner from '../../ui/Spinner.vue'
import { computed, onMounted, ref } from 'vue'
import type { Client, ClientGrant, SystemTenant } from '../../api/client'
import { errorMessage, useServices } from '../../context'
import { useI18n } from 'vue-i18n'
import Banner from '../../ui/Banner.vue'
import Button from '../../ui/Button.vue'
import CodeBlock from '../../ui/CodeBlock.vue'
import {
  authorizeURL,
  callCurl,
  expressConfig,
  nextjsEnv,
  spaJS,
  spaReact,
  tokenCurl,
  type AppFacts,
} from './snippets'

const { t } = useI18n()

// Ready-to-copy snippets for the application's type, with the tenant's
// host and the client ID filled in. The secret reaches a snippet only
// after "reveal".
const props = defineProps<{ tenant: SystemTenant; client: Client }>()
const { api } = useServices()

const revealed = ref(false)
const grants = ref<ClientGrant[]>([])
const loading = ref(false)
const error = ref('')

const facts = computed<AppFacts>(() => ({
  host: props.tenant.host,
  clientID: props.client.client_id,
  authMethod: props.client.token_endpoint_auth_method ?? 'client_secret_post',
  callbacks: props.client.callbacks ?? [],
}))
const secret = computed(() => (revealed.value && props.client.client_secret ? props.client.client_secret : null))
const hasSecret = computed(() => facts.value.authMethod !== 'none')
const type = computed(() => props.client.app_type)
const isBrowserOrNative = computed(() => type.value === 'spa' || type.value === 'native')
const wantsConnections = computed(() => type.value !== 'non_interactive')

async function load() {
  if (type.value !== 'non_interactive') return
  loading.value = true
  error.value = ''
  try {
    const all = await api.allClientGrants(props.tenant, { client_id: props.client.client_id })
    grants.value = all.filter((g) => g.subject_type === 'client')
  } catch (e) {
    error.value = errorMessage(e)
  } finally {
    loading.value = false
  }
}
onMounted(load)

// The connections note shows only while no connection is enabled: new
// applications start with every connection when the tenant flag
// enable_client_connections is on (issue #154).
const noConnection = ref(false)
const connLoading = ref(false)
const connError = ref('')
async function loadConnections() {
  if (!wantsConnections.value) return
  connLoading.value = true
  connError.value = ''
  try {
    noConnection.value = !(await api.hasClientConnection(props.tenant, props.client.client_id))
  } catch (e) {
    connError.value = errorMessage(e)
  } finally {
    connLoading.value = false
  }
}
onMounted(loadConnections)
</script>

<template>
  <div class="stack">
    <p class="m-0 muted">{{ t('quick.intro') }}</p>

    <div v-if="hasSecret && type !== 'spa' && type !== 'native'" class="card stack">
      <p v-if="!client.client_secret" class="m-0 muted" data-testid="no-secret">{{ t('quick.noSecretToReveal') }}</p>
      <template v-else>
        <p v-if="!revealed" class="m-0 muted" data-testid="secret-hidden">{{ t('quick.secretHidden') }}</p>
        <div class="row">
          <Button variant="ghost" :aria-pressed="revealed" data-testid="reveal" @click="revealed = !revealed">
            {{ revealed ? t('quick.hideSecret') : t('quick.revealSecret') }}
          </Button>
        </div>
      </template>
    </div>

    <template v-if="type === 'non_interactive'">
      <Banner v-if="error" kind="error">
        {{ error }}
        <Button variant="ghost" @click="load">{{ t('retry') }}</Button>
      </Banner>
      <Spinner v-else-if="loading" />
      <div v-else-if="grants.length === 0" class="card" data-testid="m2m-empty">
        <p class="m-0">{{ t('quick.m2mNoGrants') }}</p>
      </div>
      <template v-else>
        <p v-if="!hasSecret" class="m-0 muted">{{ t('quick.m2mPublic') }}</p>
        <section v-for="g in grants" :key="g.id" class="card stack" :data-testid="'m2m-' + g.audience">
          <CodeBlock :title="t('quick.m2mStep1', { audience: g.audience })" :code="tokenCurl(facts, g.audience, secret)" />
          <CodeBlock :title="t('quick.m2mStep2')" :code="callCurl(g.audience)" />
        </section>
      </template>
    </template>

    <template v-else-if="isBrowserOrNative">
      <section class="card stack">
        <p class="m-0 muted">{{ t('quick.authorizeHint') }}</p>
        <CodeBlock :title="t('quick.authorizeTitle')" :code="authorizeURL(facts)" />
      </section>
      <section class="card stack">
        <CodeBlock :title="t('quick.spaTitle')" :code="spaJS(facts)" />
        <CodeBlock :title="t('quick.reactTitle')" :code="spaReact(facts)" />
      </section>
    </template>

    <template v-else>
      <section class="card stack">
        <CodeBlock :title="t('quick.nextTitle')" :code="nextjsEnv(facts, secret)" />
        <CodeBlock :title="t('quick.expressTitle')" :code="expressConfig(facts, secret)" />
      </section>
    </template>

    <Banner v-if="wantsConnections && connError" kind="error">
      {{ connError }}
      <Button variant="ghost" @click="loadConnections">{{ t('retry') }}</Button>
    </Banner>
    <Spinner v-else-if="wantsConnections && connLoading" />
    <section v-else-if="wantsConnections && noConnection" class="card" data-testid="connections-note">
      <h2 class="m-0 mb-1.5 text-[1.05rem]">{{ t('quick.connectionTitle') }}</h2>
      <p class="m-0 muted">{{ t('quick.connectionNone') }}</p>
    </section>
  </div>
</template>
