<script setup lang="ts">
import {
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuPortal,
  DropdownMenuRoot,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from 'reka-ui'
import { computed, onUnmounted, ref, useTemplateRef } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { useServices, useTenant } from '../context'
import { useTenantsStore } from '../stores/tenants'
import Spinner from '../ui/Spinner.vue'
import { useI18n } from 'vue-i18n'
import CreateTenantDialog from './CreateTenantDialog.vue'

const { t } = useI18n()

const tenants = useTenantsStore()
const { api } = useServices()
const canCreateTenant = computed(() => tenants.list.some((item) => item.reserved))
onUnmounted(api.onForbidden(() => tenants.load(api)))
const tenant = useTenant()
// The visible name is also the accessible name's (WCAG 2.5.3).
const shownName = computed(() => (tenant.value?.reserved ? t('tenantAdmin.adminTenant') : tenant.value?.name ?? '—'))
const route = useRoute()
const router = useRouter()
const creating = ref(false)
// The menu item that opened the dialog is gone by the time it closes.
const trigger = useTemplateRef('trigger')

// switchTo keeps the section (home or applications) when it can.
function switchTo(name: string) {
  const section = route.name === 'applications' ? 'applications' : 'home'
  void router.push({ name: section, params: { tenant: name } })
}
</script>

<template>
  <DropdownMenuRoot>
    <DropdownMenuTrigger ref="trigger" class="inline-flex min-w-0 items-center gap-1.5 cursor-pointer rounded border border-transparent bg-header-chip px-3 py-1 font-sans text-header-text hover:border-header-text" :aria-label="t('switchTenantCurrent', { name: shownName })">
      <span class="opacity-70 max-md:hidden">{{ t('tenantLabel') }}</span>
      <strong class="truncate max-md:max-w-24">{{ shownName }}</strong>
      <span aria-hidden="true">▾</span>
    </DropdownMenuTrigger>
    <DropdownMenuPortal>
      <DropdownMenuContent class="menu" align="start" :side-offset="6">
        <DropdownMenuLabel class="menu-label">{{ t('switchTenant') }}</DropdownMenuLabel>
        <p v-if="tenants.loading" class="menu-label"><Spinner size="sm" /></p>
        <p v-else-if="tenants.error" class="menu-label" role="alert">{{ tenants.error }}</p>
        <p v-else-if="tenants.list.length === 0" class="menu-label">{{ t('noTenants') }}</p>
        <DropdownMenuItem
          v-for="item in tenants.list"
          :key="item.name"
          class="menu-item data-[current]:font-bold"
          :data-current="item.name === tenant?.name || undefined"
          @select="switchTo(item.name)"
        >
          <span>{{ item.name }}</span>
          <span v-if="item.reserved" class="muted">{{ t('tenantAdmin.adminTenant') }}</span>
          <span v-else-if="item.friendly_name && item.friendly_name !== item.name" class="muted">{{ item.friendly_name }}</span>
          <span v-if="item.name === tenant?.name" class="visually-hidden">{{ t('currentTenant') }}</span>
        </DropdownMenuItem>
        <DropdownMenuSeparator v-if="canCreateTenant" class="menu-sep" />
        <DropdownMenuItem v-if="canCreateTenant" class="menu-item" @select="creating = true">+ {{ t('createTenant') }}</DropdownMenuItem>
      </DropdownMenuContent>
    </DropdownMenuPortal>
  </DropdownMenuRoot>
  <CreateTenantDialog v-model:open="creating" @dismissed="trigger?.$el.focus()" />
</template>
