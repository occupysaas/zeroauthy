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
const name = ref(''), prefix = ref(''), busy = ref(false), error = ref('')
const back = { tab: 'connection-profiles' }

async function submit() {
  const tn = tenant.value
  if (!tn || busy.value || !name.value.trim()) return
  busy.value = true
  error.value = ''
  try {
    await api.createConnectionProfile(tn, { name: name.value.trim(), ...(prefix.value ? { connection_name_prefix_template: prefix.value } : {}) })
    await router.push({ name: 'self-service', params: { tenant: tn.name }, query: back })
  } catch (e) {
    error.value = errorMessage(e)
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <RouteModal v-if="tenant" v-slot="{ close }" :title="t('ssso.createConnectionProfile')" back="self-service" :back-query="back">
    <form class="stack" @submit.prevent="submit">
      <Banner v-if="error" kind="error">{{ error }}</Banner>
      <Field id="cp-name" :label="t('ssso.name')"><input id="cp-name" v-model="name" required maxlength="50" autocomplete="off" /></Field>
      <Field id="cp-prefix" :label="t('ssso.prefix')"><input id="cp-prefix" v-model="prefix" maxlength="15" placeholder="con-{org_name}" autocomplete="off" /></Field>
      <div class="row">
        <Button variant="primary" type="submit" :disabled="busy || !name.trim() || tenant.seeded">{{ busy ? t('creating') : t('ssso.createConnectionProfile') }}</Button>
        <Button @click="close">{{ t('cancel') }}</Button>
      </div>
    </form>
  </RouteModal>
</template>
