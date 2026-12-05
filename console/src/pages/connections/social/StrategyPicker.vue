<script setup lang="ts">
import { ComboboxAnchor, ComboboxContent, ComboboxEmpty, ComboboxInput, ComboboxItem, ComboboxPortal, ComboboxRoot, ComboboxViewport } from 'reka-ui'
import { computed, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { styleNonce } from '../../../ui/styleNonce'

const { t } = useI18n()
const nonce = styleNonce()

// A typeahead over connection types: it filters on the translated name and
// the strategy id as the operator types, and stays empty until a type is
// chosen. Each option's body is the `item` slot, so a caller can show more
// than the name (a provider's button, for instance).
const props = defineProps<{ id: string; strategies: readonly string[]; label: string; pinned?: string }>()
const model = defineModel<string>({ required: true })
const search = ref('')

const labelOf = (s: string) => t(`social.strategies.${s}`)
const shown = computed(() => {
  const q = search.value.trim().toLowerCase()
  const ordered = props.pinned && props.strategies.includes(props.pinned) ? [props.pinned, ...props.strategies.filter(s => s !== props.pinned)] : props.strategies
  if (!q || (model.value && q === labelOf(model.value).toLowerCase())) return ordered
  return ordered.filter((s) => s === props.pinned || s.includes(q) || labelOf(s).toLowerCase().includes(q))
})
</script>

<template>
  <div class="stack">
    <label :for="id" class="font-bold">{{ label }}</label>
    <ComboboxRoot v-model="model" ignore-filter open-on-focus open-on-click class="relative">
      <ComboboxAnchor class="flex">
        <ComboboxInput
          :id="id"
          v-model="search"
          class="w-full"
          autocomplete="off"
          spellcheck="false"
          :placeholder="t('social.typeSearch')"
          :display-value="(v: string) => (v ? labelOf(v) : '')"
        />
      </ComboboxAnchor>
      <!-- Portaled and positioned against the input, so the list is never
           clipped by a scrolling modal body and stacks above the dialog. -->
      <ComboboxPortal>
      <ComboboxContent
        class="z-50 max-h-[min(18rem,var(--reka-combobox-content-available-height))] w-[var(--reka-combobox-trigger-width)] overflow-y-auto rounded border border-rule bg-surface text-text shadow-lg"
        position="popper"
        :side-offset="4"
        align="start"
        avoid-collisions
      >
        <ComboboxViewport :nonce="nonce">
          <ComboboxEmpty class="px-3 py-2 muted">{{ t('social.typeNone') }}</ComboboxEmpty>
          <ComboboxItem
            v-for="s in shown"
            :key="s"
            :value="s"
            :text-value="labelOf(s)"
            :aria-label="labelOf(s)"
            :data-strategy="s"
            class="cursor-pointer px-3 py-2 data-[highlighted]:bg-active data-[state=checked]:font-bold"
          >
            <slot name="item" :strategy="s" :label="labelOf(s)">{{ labelOf(s) }}</slot>
          </ComboboxItem>
        </ComboboxViewport>
      </ComboboxContent>
      </ComboboxPortal>
    </ComboboxRoot>
  </div>
</template>
