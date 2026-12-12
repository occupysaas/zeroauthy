<script setup lang="ts">
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'

// Spinner marks an area whose data is loading. The ring is decorative; the
// polite status carries "Loading…", visible beside the ring when label is
// set (true for the standard text, or a string), and always visible under
// reduced motion, where the ring stops.
const props = withDefaults(defineProps<{ size?: 'sm' | 'md' | 'lg'; label?: boolean | string }>(), { size: 'md', label: false })
const { t } = useI18n()
const text = computed(() => (typeof props.label === 'string' && props.label ? props.label : t('loading')))
</script>

<template>
  <span :class="['spinner', `spinner-${size}`]" role="status" aria-live="polite">
    <span class="spinner-ring" aria-hidden="true" />
    <span :class="['spinner-label', label ? '' : 'visually-hidden']">{{ text }}</span>
  </span>
</template>
