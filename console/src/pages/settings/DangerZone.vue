<script setup lang="ts">
import { computed, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { useRouter } from 'vue-router'
import type { SystemTenant } from '../../api/client'
import { errorMessage, useServices } from '../../context'
import { useTenantsStore } from '../../stores/tenants'
import Banner from '../../ui/Banner.vue'
import Button from '../../ui/Button.vue'
import Modal from '../../ui/Modal.vue'

// Deleting a tenant: the operator types its name, as the API requires.
// The Admin tenant never shows this.
const props = defineProps<{ tenant: SystemTenant }>()
const { t } = useI18n()
const { api } = useServices()
const tenants = useTenantsStore()
const router = useRouter()
const open = ref(false)
const typed = ref('')
const busy = ref(false)
const error = ref('')
const matches = computed(() => typed.value === props.tenant.name)

function start() {
  typed.value = ''
  error.value = ''
  open.value = true
}

async function remove() {
  if (!matches.value) return
  busy.value = true
  error.value = ''
  try {
    await tenants.remove(api, props.tenant.name)
    open.value = false
    const next = tenants.list.find((item) => item.reserved) ?? tenants.first()
    await router.push(next ? { name: 'home', params: { tenant: next.name } } : '/')
  } catch (e) {
    error.value = errorMessage(e)
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <section class="card stack mt-6 border-danger" aria-labelledby="danger-zone">
    <h2 id="danger-zone" class="m-0 text-danger">{{ t('tenantAdmin.dangerZone') }}</h2>
    <p class="m-0">{{ t('tenantAdmin.deleteText', { name: tenant.name }) }}</p>
    <div><Button variant="danger" @click="start">{{ t('tenantAdmin.deleteTenant') }}</Button></div>
    <Modal v-model:open="open" :title="t('tenantAdmin.deleteTenant')" :description="t('tenantAdmin.deleteText', { name: tenant.name })">
      <form class="stack" novalidate @submit.prevent="remove">
        <Banner v-if="error" kind="error">{{ error }}</Banner>
        <label for="delete-tenant-name" class="font-bold">{{ t('tenantAdmin.confirmLabel', { name: tenant.name }) }}</label>
        <input id="delete-tenant-name" v-model="typed" type="text" autocomplete="off" spellcheck="false" :placeholder="tenant.name" />
        <div class="row">
          <Button variant="danger" type="submit" :disabled="busy || !matches">{{ busy ? t('tenantAdmin.deleting') : t('tenantAdmin.deleteTenant') }}</Button>
          <Button @click="open = false">{{ t('cancel') }}</Button>
        </div>
      </form>
    </Modal>
  </section>
</template>
