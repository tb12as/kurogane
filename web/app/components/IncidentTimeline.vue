<script setup lang="ts">
import type { AlertEvent, AuditEntry, Series } from '~/types/models'
import { timeline } from '~/lib/insights'

const props = defineProps<{ server: string; period: { from: string; to?: string }; series: Series[] }>()
const emit = defineEmits<{ markers: [number[]] }>()
const formatTime = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'long' }).format
const kind = ref('all')
const severity = ref('all')
const { data, pending, error, refresh } = useAsyncData(
  `timeline.${props.server}.${props.period.from}`,
  async () => {
    const to = props.period.to || new Date().toISOString()
    let from = props.period.from
    if (!props.period.to) {
      const hours = from === '7d' ? 168 : parseInt(from)
      from = new Date(Date.parse(to) - hours * 3600000).toISOString()
    }
    const query = { from, to, limit: 200 }
    const [alerts, audit] = await Promise.all([
      api.get('/alerts/events', { query: { ...query, server: props.server === 'local' ? '' : props.server } }),
      api.get('/audit', { query: { ...query, server: props.server } }),
    ])
    const events = list<AlertEvent>(alerts)
    const entries = list<AuditEntry>(audit)
    return { rows: timeline(events, entries, Date.parse(from), Date.parse(to)), from, to,
      limited: events.length >= 200 || entries.length >= 200 }
  },
)
const periodLabel = computed(() => {
  if (!data.value) return ''
  return `${formatTime(Date.parse(data.value.from))} to ${formatTime(Date.parse(data.value.to))}`
})
const rows = computed(() => (data.value?.rows || []).filter(r =>
  (kind.value === 'all' || r.type === kind.value) && (severity.value === 'all' || r.severity === severity.value),
))
watch(rows, items => emit('markers', [...new Set(items.map(r => r.time))].slice(-20)), { immediate: true })
const peaks = computed(() => {
  const metrics: string[] = []
  if (!data.value) return metrics
  const from = Date.parse(data.value.from), to = Date.parse(data.value.to)
  for (const s of props.series) {
    if (!['cpu.total_pct', 'mem.used_pct', 'disk.used_pct'].includes(s.metric)) continue
    let peak = -Infinity, at = 0
    for (const [ts, , max] of s.points) {
      if (ts >= from && ts < to && max > peak) {
        peak = max
        at = ts
      }
    }
    if (at) metrics.push(`${s.metric} ${s.labels?.mount || ''} peak ${peak.toFixed(1)}% at ${formatTime(at)}`)
  }
  return metrics
})
function download() {
  if (!data.value) return
  const lines = ['# Incident report', '', `Server: ${encodeURIComponent(props.server)}`, periodLabel.value,
    '', '## Metric peaks', '', ...peaks.value.map(p => '    ' + p.replace(/[\r\n]+/g, ' ')), '', '## Timeline', '', `Type: ${kind.value}, severity: ${severity.value}`,
    'Alerts starting in this window and audit changes. Up to 200 records per source.', '']
  for (const r of rows.value) {
    const safe = r.text.replace(/[\r\n]+/g, ' ').replace(/[\\`*_{}[\]()<>#|!]/g, '\\$&')
    lines.push(`- ${formatTime(r.time)} ${r.type} ${r.severity} ${safe}`)
  }
  const link = document.createElement('a')
  link.href = URL.createObjectURL(new Blob([lines.join('\n')], { type: 'text/markdown' }))
  link.download = 'incident.md'
  link.click()
  setTimeout(() => URL.revokeObjectURL(link.href), 1000)
}
</script>

<template>
  <Card>
    <CardHeader>
      <CardTitle>Incident timeline</CardTitle>
      <div class="flex flex-wrap gap-2">
        <FormSelect v-model="kind" label="Event type" :options="[
          { value: 'all', label: 'All events' }, { value: 'alert', label: 'Alerts' }, { value: 'audit', label: 'Audit' },
        ]" />
        <FormSelect v-model="severity" label="Severity" :options="[
          { value: 'all', label: 'All severities' }, { value: 'critical', label: 'Critical' },
          { value: 'warning', label: 'Warning' }, { value: 'info', label: 'Info' },
        ]" />
        <Button size="sm" variant="outline" :disabled="pending" @click="refresh()">Refresh events</Button>
        <Button size="sm" :disabled="!data || pending" @click="download">Export Markdown</Button>
      </div>
    </CardHeader>
    <CardContent class="space-y-2 text-sm">
      <p v-if="data" class="text-muted-foreground">
        {{ periodLabel }} · alerts starting in this window and audit changes.
        Charts mark the last 20 event times.
        <span v-if="data.limited">Showing the latest 200 records per source.</span>
      </p>
      <p v-for="peak in peaks" :key="peak">{{ peak }}</p>
      <LoadState :pending="pending" :error="error" :empty="!rows.length" empty-text="No matching events.">
        <ol class="max-h-64 divide-y overflow-auto">
          <li v-for="(row, index) in rows" :key="index" class="py-2">
            {{ formatTime(row.time) }} · {{ row.type }} {{ row.severity }} · {{ row.text }}
          </li>
        </ol>
      </LoadState>
    </CardContent>
  </Card>
</template>
