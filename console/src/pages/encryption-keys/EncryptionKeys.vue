<script setup lang="ts">
import Spinner from '../../ui/Spinner.vue'
import { computed, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { ApiError, type EncryptionKey, type WrappingKey } from '../../api/client'
import { errorMessage } from '../../context'
import { useActionContext } from '../actions/context'
import Banner from '../../ui/Banner.vue'
import Button from '../../ui/Button.vue'
import ConfirmDialog from '../../ui/ConfirmDialog.vue'
import Field from '../../ui/Field.vue'
import Modal from '../../ui/Modal.vue'
// Settings → Encryption keys (Plan 45a): the tenant's key hierarchy, rekey,
// and the customer-provided root key import (create, wrapping key, import).
const { t } = useI18n(), { api, tenant, key, capture, current } = useActionContext()
const keys = ref<EncryptionKey[]>([]), busy = ref(false), error = ref(''), missing = ref(false), notice = ref('')
const rekeying = ref(false), deleting = ref<EncryptionKey>(), confirmDelete = ref(false)
const importing = ref<EncryptionKey>(), wrapping = ref<WrappingKey>(), wrapped = ref(''), importError = ref('')
const order = ['environment-root-key', 'customer-provided-root-key', 'tenant-master-key', 'tenant-encryption-key']
const sorted = computed(() => [...keys.value].sort((a, b) => order.indexOf(a.type) - order.indexOf(b.type) || a.kid.localeCompare(b.kid)))
// The import runs in a modal; closing it drops the pending wrapping key
// (a later import reuses the pre-activation customer key).
const importOpen = computed({ get: () => !!(importing.value && wrapping.value), set: (v: boolean) => { if(!v) { importing.value = undefined; wrapping.value = undefined; wrapped.value = ''; importError.value = '' } } })
const pemHref = computed(() => wrapping.value ? 'data:application/x-pem-file;charset=utf-8,' + encodeURIComponent(wrapping.value.public_key) : '')
let sequence = 0
async function load() {
 const c = capture(), seq = ++sequence; if(!c) return
 busy.value = true; error.value = ''; missing.value = false
 try { const list = await api.listEncryptionKeys(c.tenant); if(current(c) && seq === sequence) keys.value = list }
 catch(e) { if(current(c) && seq === sequence) { missing.value = e instanceof ApiError && e.status === 501; error.value = missing.value ? '' : errorMessage(e) } }
 finally { if(current(c) && seq === sequence) busy.value = false }
}
watch(key, () => { ++sequence; notice.value = ''; rekeying.value = false; confirmDelete.value = false; deleting.value = undefined; importing.value = undefined; wrapping.value = undefined; wrapped.value = ''; void load() }, { immediate: true })
async function act(work: () => Promise<void>, done: string) {
 const c = capture(), seq = sequence; if(!c || busy.value) return
 busy.value = true; error.value = ''; notice.value = ''
 try { await work(); if(current(c) && seq === sequence) { notice.value = done; busy.value = false; await load() } }
 catch(e) { if(current(c) && seq === sequence) error.value = errorMessage(e) }
 finally { if(current(c) && seq === sequence) busy.value = false }
}
function rekey() { const c = capture(); if(c) void act(async () => { await api.rekeyEncryption(c.tenant); rekeying.value = false }, t('encryptionKeys.rekeyed')) }
function askDelete(k: EncryptionKey) { deleting.value = k; confirmDelete.value = true }
function remove() {
 const c = capture(), k = deleting.value; if(!c || !k) return
 void act(async () => { await api.deleteEncryptionKey(c.tenant, k.kid); confirmDelete.value = false; deleting.value = undefined }, t('encryptionKeys.deleted'))
}
// A pending customer key is reused, so a lost wrapping key never leaves a
// second one behind (the tenant has one current customer key slot).
async function startImport() {
 const c = capture(), seq = sequence; if(!c || busy.value) return
 busy.value = true; error.value = ''; importError.value = ''; wrapped.value = ''
 try {
  const k = keys.value.find(x => x.type === 'customer-provided-root-key' && x.state === 'pre-activation') ?? await api.createCustomerKey(c.tenant)
  const wk = await api.createWrappingKey(c.tenant, k.kid)
  if(current(c) && seq === sequence) { importing.value = k; wrapping.value = wk }
 } catch(e) { if(current(c) && seq === sequence) error.value = errorMessage(e) }
 finally { if(current(c) && seq === sequence) { busy.value = false; void load() } }
}
function submitImport() {
 const c = capture(), k = importing.value; if(!c || !k) return
 const value = wrapped.value.replace(/\s+/g, '')
 if(!value || !/^[A-Za-z0-9+/]+={0,2}$/.test(value) || value.length % 4 !== 0) { importError.value = t('encryptionKeys.wrappedInvalid'); return }
 importError.value = ''
 void act(async () => { await api.importCustomerKey(c.tenant, k.kid, value); importing.value = undefined; wrapping.value = undefined; wrapped.value = '' }, t('encryptionKeys.imported'))
}
const deletable = (k: EncryptionKey) => k.type === 'customer-provided-root-key' && (k.state === 'active' || k.state === 'pre-activation')
</script>
<template>
 <div v-if="tenant" class="stack">
  <div class="row"><h1 class="m-0">{{ t('encryptionKeys.title') }}</h1><span class="flex-1" />
   <template v-if="!missing"><Button data-testid="rekey" :disabled="busy" @click="rekeying = true">{{ t('encryptionKeys.rekey') }}</Button><Button data-testid="import-start" variant="primary" :disabled="busy" @click="startImport">{{ t('encryptionKeys.import') }}</Button></template>
  </div>
  <p class="muted">{{ t('encryptionKeys.hint') }}</p>
  <Banner v-if="missing" kind="warn">{{ t('encryptionKeys.unavailable') }}</Banner><Banner v-else-if="error" kind="error">{{ error }}</Banner><Banner v-if="notice">{{ notice }}</Banner>
  <Spinner v-if="busy" />
  <table v-if="!missing" class="data"><thead><tr><th scope="col">{{ t('encryptionKeys.kid') }}</th><th scope="col">{{ t('encryptionKeys.type') }}</th><th scope="col">{{ t('encryptionKeys.state') }}</th><th scope="col">{{ t('encryptionKeys.parent') }}</th><th scope="col">{{ t('encryptionKeys.controls') }}</th></tr></thead><tbody>
   <tr v-for="k in sorted" :key="k.kid"><td><code>{{ k.kid }}</code></td><td>{{ k.type }}</td><td>{{ k.state }}</td><td><code v-if="k.parent_kid">{{ k.parent_kid }}</code></td>
    <td><Button v-if="deletable(k)" variant="danger" :disabled="busy" @click="askDelete(k)">{{ t('encryptionKeys.delete') }}</Button></td></tr>
   <tr v-if="!keys.length && !busy"><td colspan="5">{{ t('encryptionKeys.none') }}</td></tr>
  </tbody></table>
  <Modal v-model:open="importOpen" :title="t('encryptionKeys.importTitle')" wide>
   <template v-if="importing && wrapping">
    <p>{{ t('encryptionKeys.importHint', { algorithm: wrapping.algorithm }) }}</p>
    <pre data-testid="wrapping-key">{{ wrapping.public_key }}</pre>
    <p><a :href="pemHref" download="zeroauthy-wrapping-key.pem">{{ t('encryptionKeys.download') }}</a></p>
    <Banner kind="warn">{{ t('encryptionKeys.importWarning') }}</Banner>
    <form class="stack" data-testid="import-form" @submit.prevent="submitImport">
     <Field id="wrapped-key" :label="t('encryptionKeys.wrapped')" :error="importError"><textarea id="wrapped-key" v-model="wrapped" rows="6" autocomplete="off" spellcheck="false" /></Field>
     <Banner v-if="error" kind="error">{{ error }}</Banner>
     <div class="row"><Button type="submit" variant="primary" :disabled="busy">{{ t('encryptionKeys.importSubmit') }}</Button><Button :disabled="busy" @click="importOpen = false">{{ t('cancel') }}</Button></div>
    </form>
   </template>
  </Modal>
  <ConfirmDialog v-model:open="rekeying" :title="t('encryptionKeys.rekeyTitle')" :description="t('encryptionKeys.rekeyHint')" :confirm-label="t('encryptionKeys.rekey')" :busy="busy" :error="error" @confirm="rekey" />
  <ConfirmDialog v-model:open="confirmDelete" :title="t('encryptionKeys.deleteTitle', { kid: deleting?.kid ?? '' })" :description="t('encryptionKeys.deleteHint')" :confirm-label="t('encryptionKeys.delete')" :busy="busy" :error="error" @confirm="remove" />
 </div><Banner v-else kind="error">{{ t('unknownTenant') }}</Banner>
</template>
