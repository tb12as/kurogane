<script setup lang="ts">
import type { Line } from '~/types/models'

const props = defineProps<{ scanId?: string }>()
interface Score { id: string; started_at: string; grade: string; score: number }
const { data, pending, error } = useAsyncData('scores', async () =>
  list<Score>(await api.get('/harden/scans', { query: { limit: 60 } })),
  { watch: [() => props.scanId] },
)
const lines = computed<Line[]>(() => [{
  name: 'Score',
  data: (data.value || []).slice().reverse().map(s => [Date.parse(s.started_at), s.score]),
}])
</script>

<template>
  <LoadState :pending="pending" :error="error" :empty="!data?.length" empty-text="Run a scan to start tracking scores.">
    <MetricChart v-if="data && data.length > 1" title="Last 60 hardening scores" :lines="lines" unit="pct" />
    <ul class="divide-y text-sm tabular-nums">
      <li v-for="(scan, i) in data" :key="scan.id" class="py-2">
        {{ fmtDate(scan.started_at) }} · {{ scan.grade }} · {{ scan.score.toFixed(1) }} / 100
        <span v-if="data?.[i + 1] && scan.score < data[i + 1]!.score" class="text-warn">
          Down {{ (data[i + 1]!.score - scan.score).toFixed(1) }} points
        </span>
      </li>
    </ul>
  </LoadState>
</template>
