<script setup lang="ts">
import type { RouteLocationRaw } from 'vue-router'
import Button from './Button.vue'

// A create action in a list's title row: a real link (so it opens in a new
// tab and shows its URL) that looks like the primary button. Disabled, it
// is a disabled button, since a link cannot be disabled.
defineProps<{ to: RouteLocationRaw; disabled?: boolean }>()
</script>

<template>
  <Button v-if="disabled" variant="primary" disabled><slot /></Button>
  <RouterLink
    v-else
    class="create inline-flex min-h-10 items-center rounded border border-accent bg-accent px-3.5 py-1.5 font-bold text-accent-text no-underline hover:border-accent-hover hover:bg-accent-hover hover:text-accent-text"
    :to="to"
    ><slot
  /></RouterLink>
</template>
