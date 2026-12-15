<script setup lang="ts">
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import { useRoute } from 'vue-router'
import { useActionContext } from './context'
import { activeTab, type ActionsTab } from './activeTab'
const sections: { tab: ActionsTab; route: string; label: string }[] = [
  { tab: 'library', route: 'actions', label: 'actions.library' },
  { tab: 'triggers', route: 'action-triggers', label: 'actions.triggers' },
  { tab: 'execution', route: 'action-execution', label: 'actions.execution' },
  { tab: 'tep', route: 'token-exchange-profiles', label: 'tep.title' },
  { tab: 'modules', route: 'action-modules', label: 'actions.modules' },
]
const tabs = [{ name: 'editor', label: 'actions.editor' }, { name: 'versions', label: 'actions.versions' }, { name: 'test', label: 'actions.test' }]
const route = useRoute()
const { t } = useI18n(), { tenant, id } = useActionContext()
const current = computed(() => activeTab(String(route.name)))
</script>
<template>
  <template v-if="tenant">
    <nav class="tabs flex-wrap" :aria-label="t('actions.navigation')">
      <RouterLink v-for="s in sections" :key="s.tab" class="tab" :to="{ name: s.route, params: { tenant: tenant.name } }" :aria-current="current === s.tab ? 'page' : undefined">{{ t(s.label) }}</RouterLink>
    </nav>
    <nav v-if="!String(route.name).includes('execution') && id && !String(route.name).startsWith('action-module')" class="row flex-wrap" :aria-label="t('actions.editorNavigation')">
      <RouterLink v-for="tab in tabs" :key="tab.name" :to="{ name: 'action-' + tab.name, params: { tenant: tenant.name, id } }">{{ t(tab.label) }}</RouterLink>
    </nav>
  </template>
</template>
