<script setup lang="ts">
import { useRoute, useRouter } from 'vue-router'
import Modal from './Modal.vue'

// A modal that is a route of its own: a create or edit form shown over the
// list it belongs to, so the sidebar keeps its place. Closing it goes back
// to that list (with backQuery, e.g. the tab it came from); the slot's
// close does the same for a cancel button.
const props = defineProps<{ title: string; back: string; backQuery?: Record<string, string>; wide?: boolean; full?: boolean }>()
const route = useRoute()
const router = useRouter()

function close(open: boolean) {
  if (!open) void router.push({ name: props.back, params: { tenant: route.params.tenant }, query: props.backQuery })
}
</script>

<template>
  <Modal :open="true" :title="title" :wide="wide" :full="full" @update:open="close"><slot :close="() => close(false)" /></Modal>
</template>
