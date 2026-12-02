<script setup lang="ts">
// The title row of a list page: the heading, then the page's actions on the
// right, in the same place on every page.
defineProps<{ title: string }>()
</script>

<template>
  <div class="row mb-4">
    <h1 class="m-0">{{ title }}</h1>
    <span class="flex-1" />
    <slot />
  </div>
</template>
