<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { ApiError, type SystemTenant } from '../../../api/client'
import { errorMessage, useServices } from '../../../context'
import Button from '../../../ui/Button.vue'
import Field from '../../../ui/Field.vue'
import ProviderButton from './ProviderButton.vue'
import { httpsURL } from './social'

const props = defineProps<{ tenant: SystemTenant; strategy: string; label: string; disabled?: boolean }>()
const model = defineModel<string>({ required: true })
const blocked = defineModel<boolean>('blocked', { default: false })
const { api } = useServices(), { t } = useI18n()
const uploading = ref(false), uploadError = ref('')
const error = computed(() => model.value.trim() && !httpsURL(model.value.trim()) ? t('social.iconHttps') : uploadError.value)
watch([error, uploading], () => { blocked.value = !!error.value || uploading.value }, { immediate: true, flush: 'sync' })
let generation = 0
watch(() => [props.tenant.name, props.strategy, model.value], () => {
  generation++
  uploading.value = false
  uploadError.value = ''
}, { flush: 'sync' })

async function upload(event: Event) {
  const input = event.target as HTMLInputElement
  const file = input.files?.[0]
  input.value = '' // Allow retrying the same file.
  if (!file || props.disabled || uploading.value) return
  uploadError.value = ''
  if (file.size > 262144) { uploadError.value = t('social.iconTooLarge'); return }
  if (!['image/png', 'image/jpeg', 'image/webp'].includes(file.type)) { uploadError.value = t('social.iconType'); return }
  const current = ++generation
  uploading.value = true
  try {
    const result = await api.uploadConnectionIcon(props.tenant, file)
    if (current === generation) model.value = result.icon_url
  } catch (e) {
    if (current !== generation) return
    uploadError.value = e instanceof ApiError && e.status === 409 ? t('social.iconLimit') : errorMessage(e)
  } finally {
    if (current === generation) uploading.value = false
  }
}
</script>

<template>
  <div class="stack">
    <Field id="connection-icon" :label="t('social.icon')" :hint="t('social.iconHint')" :error="error">
      <input id="connection-icon" v-model="model" type="url" :disabled="disabled || uploading" autocomplete="off" spellcheck="false" :aria-invalid="!!error" :aria-describedby="error ? 'connection-icon-hint connection-icon-error' : 'connection-icon-hint'" />
    </Field>
    <div class="stack" :aria-busy="uploading">
      <label for="connection-icon-file">{{ t('social.iconUpload') }}</label>
      <input id="connection-icon-file" type="file" accept="image/png,image/jpeg,image/webp" :disabled="disabled || uploading" aria-describedby="connection-icon-hint" @change="upload" />
      <Button data-testid="icon-remove" type="button" :disabled="disabled || uploading || !model" @click="model = ''">{{ t('social.iconRemove') }}</Button>
    </div>
    <ProviderButton data-testid="icon-preview" :strategy="strategy" :label="label" :icon-url="model.trim()" />
  </div>
</template>
