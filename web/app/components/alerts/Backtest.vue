<script setup lang="ts">
import { backtest } from '~/lib/insights'
import type { RuleCondition, Series } from '~/types/models'

const props = defineProps<{ condition: RuleCondition; holdMs: number }>()
const history = shallowRef<Series[]>()
const pending = ref(false)
watch(() => props.condition.metric, () => { history.value = undefined })
async function simulate() {
  const names = props.condition.metric
  pending.value = true
  const response = await run(() => api.get('/metrics/history', { query: { names, from: '7d', step: '1m' } }))
  if (response && names === props.condition.metric) history.value = list<Series>(response, 'series')
  pending.value = false
}
const result = computed(() => history.value && backtest(history.value, props.condition, props.holdMs))
</script>

<template>
  <div class="mt-3 space-y-2">
    <Button type="button" variant="outline" size="sm" :disabled="pending" @click="simulate">
      {{ pending ? 'Testing…' : 'Test against the last 7 days' }}
    </Button>
    <p v-if="result?.samples" role="status">
      Estimate: {{ result.incidents }} incidents · {{ result.firing }} firing minutes · longest {{ result.longest }} min.
      Based on {{ result.samples }} one-minute averages across matching series. Gaps reset the timer.
    </p>
    <p v-else-if="result" role="status">No matching history.</p>
  </div>
</template>
