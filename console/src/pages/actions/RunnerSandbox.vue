<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import type { RunnerSandbox } from '../../api/client'
import Banner from '../../ui/Banner.vue'
import { useActionContext } from './context'
// The Node runners' startup sandbox self-test (Plan 45a §6.1). The read is
// best effort: without a report nothing is shown.
const { t } = useI18n(), { api } = useActionContext()
const reports = ref<RunnerSandbox[]>([])
const unconfined = computed(() => reports.value.filter(r => r.mode !== 'linux').map(r => r.runner))
onMounted(async () => { try { const list = await api.runnerSandbox(); if(Array.isArray(list)) reports.value = list } catch { /* not shown */ } })
</script>
<template>
 <section v-if="reports.length" class="stack" data-testid="runner-sandbox">
  <h2>{{ t('actions.sandbox.title') }}</h2>
  <ul><li v-for="r in reports" :key="r.runner">{{ t('actions.sandbox.line', { runner: r.runner, mode: r.mode, result: r.self_test ? t('actions.sandbox.passed') : t('actions.sandbox.failed'), network: r.network }) }}</li></ul>
  <Banner v-if="unconfined.length" kind="warn"><span data-testid="sandbox-warning">{{ t('actions.sandbox.warning', { runners: unconfined.join(', ') }) }}</span></Banner>
 </section>
</template>
