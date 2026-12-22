<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, ref, useTemplateRef, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { useRoute } from 'vue-router'
import { useTenant } from '../context'
import { usePreferencesStore } from '../stores/preferences'
import { docsTreeURL, productParts, sourceURL } from '../links'
import Tag from '../ui/Tag.vue'
import Spinner from '../ui/Spinner.vue'
import { useTenantsStore } from '../stores/tenants'
import AccountMenu from './AccountMenu.vue'
import LanguageMenu from './LanguageMenu.vue'
import { isPlanned, plannedWhenKey, visibleSections, type Section } from './sections'
import TenantSwitcher from './TenantSwitcher.vue'
import { usePageTitle } from './pageTitle'

const { t } = useI18n()

// The frame of every signed-in page: a header with the tenant switcher and
// account menu, a grouped sidebar of every section, and the page. Below the
// md breakpoint the sidebar is a drawer behind the header's menu button.
const tenant = useTenant()
const route = useRoute()
// Until the tenant list has loaded (the router waits for it), main shows a page spinner.
const tenants = useTenantsStore()

// Consecutive sections of one group share a heading; Home has none.
const groups = computed(() => {
  const out: { group?: string; items: Section[] }[] = []
  for (const s of visibleSections(tenant.value?.reserved ?? false)) {
    const last = out[out.length - 1]
    if (last && last.group === s.group) last.items.push(s)
    else out.push({ group: s.group, items: [s] })
  }
  return out
})

// The section the page belongs to: a detail, create or sub-page keeps its
// section marked in the sidebar.
const current = computed(() => {
  const name = tenant.value?.name
  const prefix = '/t/' + (name ?? '') + '/'
  if (!name || !route.path.startsWith(prefix)) return undefined
  const rest = route.path.slice(prefix.length)
  return visibleSections(tenant.value?.reserved ?? false).find((s) => (s.path === '' ? rest === '' : rest === s.path || rest.startsWith(s.path + '/')))?.key
})

function tip(s: Section): string | undefined {
  return isPlanned(s) ? t('plannedTip', { when: t(plannedWhenKey(s.status)), apis: s.status.api.join(', ') }) : undefined
}

// Restore the last expanded group on reload. Navigating to another
// section reveals its links, but the operator can collapse it afterwards.
const prefs = usePreferencesStore()
const activeGroup = computed(() => groups.value.find(g => g.items.some(s => s.key === current.value))?.group)
const expanded = ref<string | undefined>([...prefs.openGroups].reverse().find(key => groups.value.some(g => g.group === key)) ?? activeGroup.value)
watch(current, () => {
  if (activeGroup.value) expanded.value = activeGroup.value
})
function toggleGroup(group: string) {
  prefs.toggleGroup(group, expanded.value === group)
  expanded.value = prefs.openGroups.at(-1)
}

// On wide screens the sidebar can be closed; the header's ☰ reopens it.
// Focus follows: to the ☰ on close, to the first link on reopen.
const opener = useTemplateRef<HTMLButtonElement>('openSidebarButton')
async function closeSidebar() {
  prefs.setSidebarCollapsed(true)
  await nextTick()
  opener.value?.focus()
}
async function openSidebar() {
  prefs.setSidebarCollapsed(false)
  await nextTick()
  sidebar.value?.querySelector('a')?.focus()
}

const open = ref(false)
const drawer = useTemplateRef<HTMLDialogElement>('drawer')
const button = useTemplateRef<HTMLButtonElement>('menuButton')
const sidebar = useTemplateRef<HTMLElement>('sidebar')

async function showDrawer() {
  open.value = true
  await nextTick()
  if (!open.value) return
  drawer.value?.showModal()
  sidebar.value?.querySelector('a')?.focus()
}

function close() {
  if (!open.value) return
  drawer.value?.close()
  open.value = false
  button.value?.focus()
}

function onKey(e: KeyboardEvent) {
  if (e.key === 'Escape' && !e.defaultPrevented) close()
}
const wide = window.matchMedia('(min-width: 48rem)')
function onResize() {
  if (wide.matches && open.value) {
    close()
    nextTick(() => (prefs.sidebarCollapsed ? opener.value : sidebar.value?.querySelector('a'))?.focus())
  }
}
onMounted(() => {
  document.addEventListener('keydown', onKey)
  wide.addEventListener('change', onResize)
})
onBeforeUnmount(() => {
  document.removeEventListener('keydown', onKey)
  wide.removeEventListener('change', onResize)
})
watch(() => route.fullPath, close)
usePageTitle(computed(() => route.path), computed(() => tenant.value?.name))
</script>

<template>
  <a class="absolute -left-[999px] z-20 bg-surface px-3 py-1.5 focus:top-2 focus:left-4" href="#main">{{ t('skipToContent') }}</a>
  <header class="flex items-center gap-4 bg-header px-5 py-2.5 text-header-text max-md:gap-2 max-md:px-3">
    <button
      v-if="tenant"
      ref="menuButton"
      type="button"
      class="rounded border border-header-chip bg-transparent px-2.5 py-1 text-header-text md:hidden"
      aria-controls="sections-nav"
      :aria-expanded="open"
      :aria-label="t('menu')"
      @click="showDrawer"
    >
      ☰
    </button>
    <button
      v-if="tenant && prefs.sidebarCollapsed"
      ref="openSidebarButton"
      type="button"
      class="rounded border border-header-chip bg-transparent px-2.5 py-1 text-header-text max-md:hidden"
      aria-controls="sections-nav"
      aria-expanded="false"
      :aria-label="t('sidebar.open')"
      :title="t('sidebar.open')"
      @click="openSidebar"
    >
      ☰
    </button>
    <RouterLink class="text-lg font-bold tracking-widest text-header-text uppercase no-underline hover:text-header-text" to="/">{{ productParts[0] }}<span class="text-header-accent">{{ productParts[1] }}</span></RouterLink>
    <TenantSwitcher />
    <span class="flex-1" />
    <nav class="flex gap-4 max-md:hidden" :aria-label="t('navProject')">
      <a class="text-header-text no-underline hover:underline" :href="docsTreeURL()" target="_blank" rel="noopener noreferrer">{{ t('docs') }}</a>
      <a class="text-header-text no-underline hover:underline" :href="sourceURL" target="_blank" rel="noopener noreferrer">{{ t('source') }}</a>
    </nav>
    <LanguageMenu />
    <AccountMenu />
  </header>
  <div class="flex min-h-[calc(100vh-3.5rem)] max-md:flex-col">
    <component
      :is="open ? 'dialog' : 'div'"
      v-if="tenant"
      ref="drawer"
      :class="open ? 'sidebar-drawer' : 'contents'"
      :aria-label="open ? t('menu') : undefined"
      @cancel.prevent="close"
      @click.self="close"
    >
      <nav
        id="sections-nav"
        ref="sidebar"
        class="w-56 shrink-0 border-r-[3px] border-rule px-2 py-4 max-md:min-h-full max-md:w-full max-md:border-r-0"
        :class="{ 'max-md:hidden': !open, 'md:hidden': prefs.sidebarCollapsed }"
        :aria-label="t('navSections')"
      >
        <ul class="m-0 grid list-none gap-0.5 p-0">
          <template v-for="(g, i) in groups" :key="g.group ?? ''">
            <li v-if="g.group">
              <h2 class="m-0 mt-1">
                <button
                  type="button"
                  class="flex w-full cursor-pointer items-center gap-2 border-0 bg-transparent min-h-11 px-3 py-2 text-left text-xs font-bold tracking-widest text-accent uppercase hover:bg-active"
                  :aria-expanded="expanded === g.group"
                  :aria-controls="'nav-group-' + i"
                  @click="toggleGroup(g.group)"
                ><span class="flex-1">{{ t(g.group) }}</span><svg aria-hidden="true" class="size-3 shrink-0 motion-safe:transition-transform" :class="{ '-rotate-90': expanded !== g.group }" viewBox="0 0 12 12"><path d="M2 4l4 4 4-4" fill="none" stroke="currentColor" stroke-width="2" /></svg></button>
              </h2>
              <ul v-show="expanded === g.group" :id="'nav-group-' + i" class="m-0 grid list-none gap-0.5 pl-2">
                <li v-for="s in g.items" :key="s.key">
                  <RouterLink
                    class="flex items-center gap-2 border-l-[3px] border-transparent px-3 py-2 font-bold text-text no-underline hover:bg-active aria-[current=page]:border-accent aria-[current=page]:bg-active"
                    @click="close"
                    :to="{ name: s.key, params: { tenant: tenant.name } }"
                    :class="{ 'border-accent bg-active': s.key === current }"
                    :title="tip(s)"
                    active-class=""
                    exact-active-class="active"
                  >
                    <span>{{ t(s.label) }}</span>
                    <Tag v-if="isPlanned(s)">{{ t('planned') }}</Tag>
                  </RouterLink>
                </li>
              </ul>
            </li>
            <template v-else>
              <li v-for="s in g.items" :key="s.key" class="flex items-stretch">
                <RouterLink
                  @click="close"
                  class="flex flex-1 items-center gap-2 border-l-[3px] border-transparent px-3 py-2 font-bold text-text no-underline hover:bg-active aria-[current=page]:border-accent aria-[current=page]:bg-active"
                  :to="{ name: s.key, params: { tenant: tenant.name } }"
                  :class="{ 'border-accent bg-active': s.key === current }"
                  :title="tip(s)"
                  active-class=""
                  exact-active-class="active"
                >
                  <span>{{ t(s.label) }}</span>
                  <Tag v-if="isPlanned(s)">{{ t('planned') }}</Tag>
                </RouterLink>
                <button
                  v-if="s.key === 'home'"
                  type="button"
                  class="flex cursor-pointer items-center rounded border-0 bg-transparent px-2.5 text-text hover:bg-active max-md:min-w-11 max-md:justify-center"
                  aria-controls="sections-nav"
                  aria-expanded="true"
                  :aria-label="t('sidebar.collapse')"
                  :title="t('sidebar.collapse')"
                  @click="open ? close() : closeSidebar()"
                >
                  <span v-if="open" aria-hidden="true" class="text-2xl">×</span>
                  <svg v-else aria-hidden="true" class="size-4 shrink-0" viewBox="0 0 16 16"><path d="M2 3v10M14 8H5M9 4L5 8l4 4" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" /></svg>
                </button>
              </li>
            </template>
          </template>
          <li class="mt-4 border-t border-rule pt-2 md:hidden">
            <a class="block px-3 py-2 font-bold text-text no-underline hover:bg-active" :href="docsTreeURL()" target="_blank" rel="noopener noreferrer">{{ t('docs') }}</a>
            <a class="block px-3 py-2 font-bold text-text no-underline hover:bg-active" :href="sourceURL" target="_blank" rel="noopener noreferrer">{{ t('source') }}</a>
          </li>
        </ul>
      </nav>
    </component>
    <main id="main" tabindex="-1" class="min-w-0 flex-1 px-8 py-6 focus:outline-none max-md:p-4">
      <Spinner v-if="!tenants.loaded" size="lg" data-testid="shell-loading" />
      <RouterView />
    </main>
  </div>
</template>
