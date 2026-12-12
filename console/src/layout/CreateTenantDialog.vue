<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { useRouter } from 'vue-router'
import { errorMessage, useServices } from '../context'
import { useTenantsStore } from '../stores/tenants'
import { useI18n } from 'vue-i18n'
import Banner from '../ui/Banner.vue'
import Button from '../ui/Button.vue'
import Field from '../ui/Field.vue'
import Modal from '../ui/Modal.vue'
import DomainRows from '../tenants/DomainRows.vue'
import { cleanDomains, domainProblems } from '../tenants/domains'

const { t } = useI18n()

const open = defineModel<boolean>('open', { required: true })
const emit = defineEmits<{ dismissed: [] }>()
// Successful creation leaves focus to the new tenant's page heading.
let createdTenant = false
const { api } = useServices()
const tenants = useTenantsStore()
const router = useRouter()
const name = ref('')
const domains = ref<string[]>([''])
const error = ref('')
const busy = ref(false)
// Each domain points at the Admin tenant host with a CNAME record.
const target = computed(() => tenants.list.find((item) => item.reserved)?.host.replace(/:\d+$/, '') ?? '')
// The first domain is required; the rest are optional.
const invalid = computed(() => !domains.value[0]?.trim() || domainProblems(domains.value, tenants.list).some(Boolean))

watch(open, (v) => {
  if (v) {
    createdTenant = false
    name.value = ''
    domains.value = ['']
    error.value = ''
  }
})

async function submit() {
  busy.value = true
  error.value = ''
  try {
    const created = await tenants.create(api, { name: name.value.trim(), domains: cleanDomains(domains.value) })
    createdTenant = true
    open.value = false
    await router.push({ name: 'home', params: { tenant: created.name } })
  } catch (e) {
    error.value = errorMessage(e)
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <Modal v-model:open="open" :title="t('createTenant')" @closed="!createdTenant && emit('dismissed')">
    <form class="stack" novalidate @submit.prevent="submit">
      <Banner v-if="error" kind="error">{{ error }}</Banner>
      <Field id="tenant-name" :label="t('tenantName')" :hint="t('tenantNameHint')">
        <input
          id="tenant-name"
          v-model="name"
          type="text"
          required
          autocomplete="off"
          spellcheck="false"
          pattern="[a-z0-9]([a-z0-9-]*[a-z0-9])?"
          maxlength="63"
          aria-describedby="tenant-name-hint"
        />
      </Field>
      <fieldset class="m-0 border-0 p-0">
        <legend class="mb-1 font-bold">{{ t('tenantDomains') }}</legend>
        <p v-if="target" id="tenant-domains-hint" class="muted mt-0 text-sm">{{ t('tenantAdmin.domainsHint', { target }) }}</p>
        <DomainRows v-model="domains" id-prefix="tenant-domain" :name="name.trim()" />
      </fieldset>
      <div class="row">
        <Button variant="primary" type="submit" :disabled="busy || !name.trim() || invalid">{{ busy ? t('creating') : t('create') }}</Button>
        <Button @click="open = false">{{ t('cancel') }}</Button>
      </div>
    </form>
  </Modal>
</template>
