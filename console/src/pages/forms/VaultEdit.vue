<script setup lang="ts">
import Spinner from '../../ui/Spinner.vue'
import { ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { useRouter } from 'vue-router'
import type { VaultConnection } from '../../api/client'
import { errorMessage } from '../../context'
import { coreApps, parseObject, unavailable, useFormsContext, vaultApps } from './shared'
import Banner from '../../ui/Banner.vue'
import Button from '../../ui/Button.vue'
import Field from '../../ui/Field.vue'
import RouteModal from '../../ui/RouteModal.vue'
const { t } = useI18n(), router = useRouter(), { api, tenant, key, capture, current } = useFormsContext()
const name = ref(''), app = ref('HTTP'), setup = ref(''), current_ = ref<VaultConnection>(), busy = ref(false), loaded = ref(false), error = ref(''), missing = ref(false), notice = ref('')
let sequence = 0
async function load() {
 const c = capture(), seq = ++sequence
 loaded.value = false; error.value = ''; missing.value = false; notice.value = ''; name.value = ''; app.value = 'HTTP'; setup.value = ''; current_.value = undefined
 if(!c) return
 if(!c.id) { loaded.value = true; return }
 busy.value = true
 try { const v = (await api.listVaultConnections(c.tenant)).find(x => x.id === c.id); if(current(c) && seq === sequence) { if(!v) throw new Error(t('forms.vaultMissing')); current_.value = v; name.value = v.name; app.value = v.app_id; loaded.value = true } }
 catch(e) { if(current(c) && seq === sequence) { missing.value = unavailable(e); error.value = missing.value ? '' : errorMessage(e) } }
 finally { if(current(c) && seq === sequence) busy.value = false }
}
watch(key, load, { immediate: true })
async function save() {
 const c = capture(), seq = sequence; if(!c || busy.value || !loaded.value) return
 error.value = ''; notice.value = ''
 let s: Record<string, unknown> | undefined
 if(setup.value.trim()) { try { s = parseObject(setup.value) } catch(e) { error.value = t((e as Error).message); return } }
 if(!name.value.trim()) { error.value = t('forms.nameRequired'); return }
 busy.value = true
 try {
  if(c.id) { const v = await api.updateVaultConnection(c.tenant, c.id, { name: name.value, ...(s ? { setup: s } : {}) }); if(current(c) && seq === sequence) { current_.value = v; setup.value = ''; notice.value = t('forms.saved') } }
  else { const v = await api.createVaultConnection(c.tenant, { name: name.value, app_id: app.value, ...(s ? { setup: s } : {}) }); if(current(c) && seq === sequence) { setup.value = ''; await router.push({ name: 'vault-edit', params: { tenant: c.tenant.name, id: v.id } }) } }
 } catch(e) { if(current(c) && seq === sequence) error.value = errorMessage(e) }
 finally { if(current(c) && seq === sequence) busy.value = false }
}
</script>
<template>
 <RouteModal v-if="tenant" v-slot="{ close }" :title="current_ ? t('forms.editVault') : t('forms.createVault')" back="forms" :back-query="{ tab: 'vault' }" wide><div class="stack">
  <Banner v-if="missing" kind="warn">{{ t('forms.unavailable') }}</Banner><Banner v-else-if="error" kind="error">{{ error }}</Banner><Banner v-if="notice">{{ notice }}</Banner>
  <Banner v-if="!coreApps.includes(app)" kind="warn">{{ t('forms.vaultStored') }}</Banner>
  <p v-if="current_" class="muted">{{ t('forms.fingerprint', { fp: current_.fingerprint }) }} · {{ current_.ready ? t('forms.readyYes') : t('forms.readyNo') }}</p>
  <Spinner v-if="!loaded && !error && !missing" />
  <form v-if="loaded" class="stack" data-testid="vault-form" @submit.prevent="save">
   <Field id="vault-name" :label="t('forms.name')"><input id="vault-name" v-model="name" required maxlength="150"></Field>
   <Field id="vault-app" :label="t('forms.app')"><select id="vault-app" v-model="app" :disabled="!!current_"><option v-for="a in vaultApps" :key="a" :value="a">{{ coreApps.includes(a) ? a : t('labelWithNote', { label: a, note: t('forms.storedOnly') }) }}</option></select></Field>
   <Field id="vault-setup" :label="t('forms.setup')" :hint="t('forms.setupHint')"><textarea id="vault-setup" v-model="setup" rows="8" spellcheck="false" autocomplete="off" class="mono" /></Field>
   <div class="row"><Button type="submit" variant="primary" :disabled="busy || !loaded">{{ t('forms.save') }}</Button><Button @click="close">{{ t('cancel') }}</Button></div>
  </form>
 </div></RouteModal><Banner v-else kind="error">{{ t('unknownTenant') }}</Banner>
</template>
