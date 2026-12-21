<script setup lang="ts">
import { useIntervalFn } from '@vueuse/core'
import type { components } from '~/types/api'

type Average = components['schemas']['MetricAverage']
const props = defineProps<{ id: string }>()
const days = ref(7)
const { data, pending, error, refresh } = useAsyncData(
  () => `usage.${props.id}.${days.value}`,
  async () => {
    const query = { days: days.value }
    if (props.id === 'local') return api.get('/metrics/summary', { query })
    return api.get('/servers/{id}/metrics/summary', { path: { id: props.id }, query })
  },
)
useIntervalFn(() => refresh(), 60_000)

const fields = computed(() => {
  const rows = data.value ?? []
  function field(label: string, metric: Average['metric'], instance?: string) {
    const row = rows.find(r => r.metric === metric && r.instance === instance)
    let value = pct(row?.average)
    if (metric === 'redis.memory_used_bytes') value = bytes(row?.average)
    return { label, value, minutes: row?.minutes }
  }
  const result = [field('CPU', 'cpu.total_pct'), field('Memory', 'mem.used_pct')]
  const instances = new Set(rows.map(r => r.instance).filter((name): name is string => !!name))
  for (const name of [...instances].sort()) {
    result.push(
      field(`Redis hit ratio · ${name}`, 'redis.hit_ratio', name),
      field(`Redis memory · ${name}`, 'redis.memory_used_bytes', name),
    )
  }
  return result
})
</script>

<template>
  <Card class="gap-4">
    <CardHeader class="flex flex-row flex-wrap items-center justify-between gap-3">
      <div class="space-y-1.5">
        <CardTitle>Usage averages</CardTitle>
        <CardDescription>Last {{ days }} days including today (UTC). Only recorded minutes count.</CardDescription>
      </div>
      <div class="flex min-w-0 flex-wrap items-center gap-2">
        <slot />
        <Tabs v-model="days">
          <TabsList aria-label="Usage summary period">
            <TabsTrigger v-for="n in [7, 14, 30]" :key="n" :value="n">{{ n }}d</TabsTrigger>
          </TabsList>
        </Tabs>
      </div>
    </CardHeader>
    <CardContent>
      <LoadState
        :pending="pending && !data" :error="error" :empty="!data?.length"
        empty-text="No recorded minutes for this period."
      >
        <dl class="grid grid-cols-2 gap-4 tabular-nums lg:grid-cols-4">
          <div v-for="item in fields" :key="item.label">
            <dt class="text-sm break-words text-muted-foreground">{{ item.label }}</dt>
            <dd class="text-xl font-semibold">{{ item.value }}</dd>
            <dd v-if="item.minutes" class="text-xs text-muted-foreground">{{ num(item.minutes) }} min</dd>
          </div>
        </dl>
      </LoadState>
    </CardContent>
  </Card>
</template>
