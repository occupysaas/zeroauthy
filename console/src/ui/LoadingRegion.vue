<script setup lang="ts">
import Spinner from './Spinner.vue'

// LoadingRegion is an area filled by a read. First load (loading, nothing
// loaded yet): the spinner stands in for the content. Reload (loading, with
// content already shown): the content stays, dimmed and inert, under an
// overlaid spinner. minHeight keeps the area from collapsing meanwhile.
withDefaults(defineProps<{ loading: boolean; loaded?: boolean; minHeight?: 'row' | 'panel' | 'page'; size?: 'sm' | 'md' | 'lg'; label?: boolean | string }>(), {
  loaded: false,
  minHeight: 'panel',
  size: 'md',
  label: false,
})
</script>

<template>
  <div :class="['loading-region', `min-h-${minHeight}`]" :aria-busy="loading ? 'true' : undefined">
    <div v-if="loading && !loaded" class="loading-first"><Spinner :size="size" :label="label" /></div>
    <template v-else>
      <div :class="['loading-content', loading ? 'is-dimmed' : '']" :inert="loading || undefined"><slot /></div>
      <div v-if="loading" class="loading-overlay"><Spinner :size="size" :label="label" /></div>
    </template>
  </div>
</template>
