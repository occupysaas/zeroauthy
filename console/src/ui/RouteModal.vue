<script setup lang="ts">
import { ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { useRoute, useRouter } from 'vue-router'
import ConfirmDialog from './ConfirmDialog.vue'
import Modal from './Modal.vue'

const { t } = useI18n()

// A modal that is a route of its own: a create or edit form shown over the
// list it belongs to, so the sidebar keeps its place. Closing it goes back
// to that list (with backQuery, e.g. the tab it came from); the slot's
// close does the same for a cancel button. With confirmClose, a close that
// would throw away unsaved work (Escape, the X, Cancel) asks first.
const props = defineProps<{ title: string; back: string; backQuery?: Record<string, string>; wide?: boolean; full?: boolean; confirmClose?: () => boolean }>()
const route = useRoute()
const router = useRouter()
const asking = ref(false)

function leave() {
  asking.value = false
  void router.push({ name: props.back, params: { tenant: route.params.tenant }, query: props.backQuery })
}

function close(open: boolean) {
  if (open) return
  if (props.confirmClose?.()) asking.value = true
  else leave()
}
</script>

<template>
  <Modal :open="true" :title="title" :wide="wide" :full="full" @update:open="close"><slot :close="() => close(false)" /></Modal>
  <ConfirmDialog v-if="confirmClose" v-model:open="asking" :title="t('unsaved.title')" :description="t('unsaved.hint')" :confirm-label="t('unsaved.discard')" @confirm="leave" />
</template>
