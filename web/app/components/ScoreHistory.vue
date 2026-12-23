<script setup lang="ts">
import { changedChecks } from '~/lib/insights'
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
const compared = ref('')
const changes = ref<ReturnType<typeof changedChecks>>([])
const busy = ref(false)
async function compare(current: string, previous: string) {
  if (busy.value) return
  busy.value = true
  const scan = (id: string) => api.get(`/harden/scans/${encodeURIComponent(id)}`)
  const pair = await run(() => Promise.all([scan(previous), scan(current)]))
  busy.value = false
  if (!pair) return
  changes.value = changedChecks(list(pair[0].results), list(pair[1].results))
  compared.value = current
}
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
        <Button v-if="data?.[i + 1]" size="sm" variant="ghost" :disabled="busy"
          @click="compare(scan.id, data[i + 1]!.id)">Compare with previous</Button>
        <div v-if="compared === scan.id" role="status">
          <p v-if="!changes.length">No checks switched between pass and fail.</p>
          <p v-for="c in changes" :key="c.check_id" :class="{ 'text-warn': c.status === 'fail' }">
            {{ c.status === 'fail' ? 'Regression' : 'Fixed' }} · {{ c.check_id }} {{ c.title }}
          </p>
        </div>
      </li>
    </ul>
  </LoadState>
</template>
