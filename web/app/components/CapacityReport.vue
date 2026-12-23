<script setup lang="ts">
import type { Series, Line } from '~/types/models'
import { forecast } from '~/lib/insights'

const props = defineProps<{ path: string }>()
const { data, pending, error, refresh } = useAsyncData(`capacity.${props.path}`, async () => {
  const names = 'disk.used_pct,mem.used_pct,redis.memory_used_pct,website.up,website.latency_ms'
  return list<Series>(await api.get(props.path, { query: { from: '168h', step: '1h', names } }), 'series')
})
const capacity = computed(() => (data.value || []).filter(s => s.metric.endsWith('_pct')).map(s => ({
  name: [s.metric, s.labels?.mount, s.labels?.instance].filter(Boolean).join(' '),
  result: forecast(s.points, Date.now()),
})))
const websites = computed(() => (data.value || []).filter(s => s.metric === 'website.up' && s.points.length).map(s => ({
  site: s.labels?.site,
  uptime: 100 * s.points.reduce((sum, p) => sum + p[1], 0) / s.points.length,
  hours: s.points.length,
})))
const latency = computed<Line[]>(() => (data.value || []).filter(s => s.metric === 'website.latency_ms').map(s => ({
  name: s.labels?.site || 'Website', data: s.points.map(p => [p[0], p[1]]),
})))
</script>

<template>
  <Card>
    <CardHeader>
      <CardTitle>Capacity and website uptime · last 7 days</CardTitle>
      <Button size="sm" variant="outline" :disabled="pending" @click="refresh()">Refresh</Button>
    </CardHeader>
    <CardContent class="space-y-3 text-sm">
      <LoadState :pending="pending" :error="error" :empty="!data?.length" empty-text="No recorded metrics.">
        <p class="text-muted-foreground">Linear projection from hourly history. At least 120 recent observations are required.</p>
        <p v-for="row in capacity" :key="row.name"><strong>{{ row.name }}</strong> · {{ row.result }}</p>
        <p v-for="w in websites" :key="w.site">{{ w.site }} · {{ w.uptime.toFixed(2) }}% up across {{ w.hours }} hourly observations</p>
        <p v-if="!websites.length" class="text-muted-foreground">No website history. Checks are opt-in under collector.websites.</p>
        <MetricChart v-if="latency.length" title="Website response time (ms)" unit="num" :lines="latency" />
      </LoadState>
    </CardContent>
  </Card>
</template>
