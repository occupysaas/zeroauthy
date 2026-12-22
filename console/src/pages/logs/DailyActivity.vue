<script setup lang="ts">
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import type { LogStat } from '../../api/client'

const props = defineProps<{ stats: LogStat[] }>()
const { t } = useI18n()
const series = [
  { key: 'logins', label: 'monitor.logins', fill: 'var(--accent)', color: 'bg-accent' },
  { key: 'signups', label: 'monitor.signups', fill: 'var(--focus)', color: 'bg-focus' },
  { key: 'refreshed_users', label: 'monitor.refreshedUsers', fill: 'var(--text)', color: 'bg-text' },
] as const
const peak = computed(() => Math.max(0, ...props.stats.flatMap(day => series.map(s => day[s.key] ?? 0))))
const total = (field: 'logins' | 'signups') => props.stats.reduce((sum, day) => sum + day[field], 0)
const height = (value: number) => (value ?? 0) / Math.max(1, peak.value) * 180
const step = computed(() => 860 / Math.max(1, props.stats.length))
</script>

<template>
  <section class="card stack" data-testid="daily-stats">
    <h2>{{ t('monitor.activity') }}</h2>
    <div class="row flex-wrap gap-6">
      <span v-for="s in series" :key="s.key" class="row">
        <span class="inline-block h-3 w-3" :class="s.color" />{{ t(s.label) }}
        <!-- A user can refresh on several days. Summing daily counts would count them repeatedly. -->
        <strong v-if="s.key !== 'refreshed_users'">{{ total(s.key) }}</strong>
      </span>
    </div>
    <svg v-if="stats.length" viewBox="0 0 900 230" role="img" :aria-label="t('monitor.activity')" class="block w-full">
      <line x1="15" y1="205" x2="885" y2="205" stroke="currentColor" opacity="0.25" />
      <g v-for="(day, i) in stats" :key="day.date">
        <title>{{ day.date.slice(0, 10) }}: {{ series.map(s => t('labeledValue', { label: t(s.label), value: day[s.key] ?? 0 })).join(', ') }}</title>
        <rect v-for="(s, j) in series" :key="s.key" :x="20 + (i + j * 0.29) * step"
          :y="205 - height(day[s.key])" :width="step * 0.25" :height="height(day[s.key])" :fill="s.fill" />
      </g>
      <text x="20" y="225" fill="currentColor" font-size="12">{{ stats[0]?.date.slice(0, 10) }}</text>
      <text x="880" y="225" text-anchor="end" fill="currentColor" font-size="12">{{ stats.at(-1)?.date.slice(0, 10) }}</text>
      <text x="20" y="15" fill="currentColor" font-size="12">{{ Math.max(1, peak) }}</text>
    </svg>
    <p v-if="!peak" class="muted">{{ t('monitor.statsEmpty') }}</p>
    <details>
      <summary>{{ t('monitor.dailyData') }}</summary>
      <div class="overflow-x-auto">
        <table class="data">
          <thead><tr><th>{{ t('monitor.day') }}</th><th v-for="s in series" :key="s.key">{{ t(s.label) }}</th></tr></thead>
          <tbody>
            <tr v-for="day in stats" :key="day.date">
              <td>{{ day.date.slice(0, 10) }}</td>
              <td v-for="s in series" :key="s.key">{{ day[s.key] ?? 0 }}</td>
            </tr>
          </tbody>
        </table>
      </div>
    </details>
  </section>
</template>
