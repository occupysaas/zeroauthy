<script setup lang="ts">
import { ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { useRouter } from 'vue-router'
import { errorMessage, useServices, useTenant } from '../../context'
import Banner from '../../ui/Banner.vue'
import Button from '../../ui/Button.vue'
import Field from '../../ui/Field.vue'
import RouteModal from '../../ui/RouteModal.vue'

const { t } = useI18n()
const { api } = useServices()
const tenant = useTenant()
const router = useRouter()
const name = ref(''), busy = ref(false), error = ref('')

// A new profile opens at once, so its branding and tickets come next.
async function submit() {
  const tn = tenant.value
  if (!tn || busy.value || !name.value.trim()) return
  busy.value = true
  error.value = ''
  try {
    const p = await api.createSelfServiceProfile(tn, { name: name.value.trim() })
    await router.push({ name: 'self-service-profile', params: { tenant: tn.name, id: p.id } })
  } catch (e) {
    error.value = errorMessage(e)
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <RouteModal v-if="tenant" v-slot="{ close }" :title="t('ssso.create')" back="self-service">
    <form class="stack" @submit.prevent="submit">
      <Banner v-if="error" kind="error">{{ error }}</Banner>
      <Field id="ssso-name" :label="t('ssso.name')"><input id="ssso-name" v-model="name" required maxlength="100" autocomplete="off" /></Field>
      <div class="row">
        <Button variant="primary" type="submit" :disabled="busy || !name.trim() || tenant.seeded">{{ busy ? t('creating') : t('ssso.create') }}</Button>
        <Button @click="close">{{ t('cancel') }}</Button>
      </div>
    </form>
  </RouteModal>
</template>
