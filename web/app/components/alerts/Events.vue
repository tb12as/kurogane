<script setup lang="ts">
import type { components } from '~/types/api'
import type { AlertEvent } from '~/types/models'

const live = useLive()
const fleet = useFleet()
const state = ref('all')
const period = ref('today')
const fromDate = ref('')
const toDate = ref('')
const periodOptions = [
  { value: 'today', label: 'Today' },
  { value: '1', label: 'Last 24 hours' },
  { value: '7', label: 'Last 7 days' },
  { value: '30', label: 'Last 30 days' },
  { value: 'custom', label: 'Custom' },
]
const periodNow = ref(new Date())
const periodQuery = computed(() => alertPeriod(period.value, fromDate.value, toDate.value, periodNow.value))
const query = computed(() => {
  let eventState = state.value
  if (eventState === 'all') eventState = ''
  return { ...periodQuery.value, state: eventState }
})
const periodError = computed(() => {
  if (periodQuery.value) return null
  return new Error('Invalid custom period: choose both dates with From on or before To.')
})
const { data: summary, pending: summaryPending, error: summaryError, refresh: refreshSummary } = useAsyncData(
  'alerts.summary',
  async (): Promise<components['schemas']['Summary'] | null> => {
    if (!periodQuery.value) return null
    return api.get('/alerts/events/summary', { query: periodQuery.value })
  },
  { watch: [periodQuery] },
)
const channel = ref('')
const sendOpen = ref(false)
const { data: channels, pending: channelsPending, error: channelsError, refresh: loadChannels } = useAsyncData(
  'alerts.summary.channels',
  async () => {
    return list<components['schemas']['ChannelInfo']>(await api.get('/alerts/channels'))
  },
  { immediate: false },
)
watch(sendOpen, open => {
  if (open) {
    channel.value = ''
    loadChannels()
  }
})
const channelOptions = computed(() => (channels.value ?? [])
  .filter(c => c.type !== 'pagerduty' && c.ready && c.name)
  .map(c => ({ value: c.name!, label: c.name! })))
const sending = ref(false)
async function sendSummary() {
  if (!channel.value || !periodQuery.value) return
  sending.value = true
  try {
    const result = await run(() => api.post('/alerts/events/summary/send', {
      channel: channel.value, ...periodQuery.value,
    }), 'Summary sent')
    if (result !== undefined) sendOpen.value = false
  } finally {
    sending.value = false
  }
}
const { data, pending, error, refresh } = useAsyncData(
  'alerts.events',
  async () => {
    if (!periodQuery.value) return []
    return list<AlertEvent>(await api.get('/alerts/events', { query: { ...query.value, limit: 500 } }), 'events')
  },
  { watch: [query] },
)
watch(
  [period, fromDate, toDate, () => live.tick.value.alert],
  () => { periodNow.value = new Date() },
)

async function act(e: AlertEvent, what: 'ack' | 'noise') {
  if (what === 'ack') await run(() => api.post(`/alerts/events/${e.id}/ack`), 'Acknowledged')
  else await run(() => api.post(`/alerts/events/${e.id}/noise`, { noise: !e.noise }), 'Noise classification updated')
  refresh()
  refreshSummary()
}
</script>

<template>
  <div class="flex flex-wrap items-center gap-2">
    <div class="min-w-0 flex-1 sm:w-44 sm:flex-none">
      <FormSelect v-model="period" :options="periodOptions" label="Period" />
    </div>
    <div v-if="period === 'custom'" class="order-1 flex w-full flex-wrap items-center gap-2 sm:order-none sm:w-auto">
      <Label for="events-from">From</Label>
      <Input id="events-from" v-model="fromDate" type="date" class="w-auto" />
      <Label for="events-to">To</Label>
      <Input id="events-to" v-model="toDate" type="date" class="w-auto" />
    </div>
    <div class="min-w-0 flex-1 sm:w-44 sm:flex-none">
      <FormSelect
        v-model="state"
        :options="[{ value: 'all', label: 'All states' }, 'open', 'firing', 'acknowledged', 'resolved']"
        label="State"
      />
    </div>
    <Button
      as="a"
      variant="outline"
      class="order-2 w-full sm:ml-auto sm:w-auto"
      v-if="periodQuery && data?.length"
      :href="apiUrl('/alerts/events/export', { ...query, format: 'csv' })"
      download="alerts.csv"
    >
      Export CSV
    </Button>
  </div>
  <Card v-if="periodQuery && (summaryPending || summaryError || summary?.total)" class="gap-4">
    <CardHeader class="flex flex-row flex-wrap items-center justify-between gap-3">
      <CardTitle>Event summary</CardTitle>
      <div v-if="summary?.total && !summaryError" class="flex flex-wrap items-center gap-2">
        <Button
          as="a" variant="outline" size="sm"
          :href="apiUrl('/alerts/events/summary', { ...periodQuery, format: 'csv' })"
        >Summary CSV</Button>
        <Dialog v-if="can('admin')" v-model:open="sendOpen">
          <DialogTrigger as-child>
            <Button variant="outline" size="sm">Send summary</Button>
          </DialogTrigger>
          <DialogContent>
            <DialogHeader>
              <DialogTitle>Send event summary</DialogTitle>
              <DialogDescription>Choose a channel for the selected period.</DialogDescription>
            </DialogHeader>
            <LoadState :pending="channelsPending" :error="channelsError">
              <template v-if="channelOptions.length">
                <FormSelect
                  v-model="channel" :options="channelOptions" label="Summary channel" placeholder="Choose channel"
                />
                <DialogFooter>
                  <Button :disabled="sending || !channel" @click="sendSummary">Send</Button>
                </DialogFooter>
              </template>
              <p v-else class="text-sm">
                No channels are ready.
                <NuxtLink class="underline underline-offset-4" :to="{ query: { tab: 'channels' } }">Configure a channel</NuxtLink>
              </p>
            </LoadState>
          </DialogContent>
        </Dialog>
      </div>
    </CardHeader>
    <CardContent>
      <LoadState :pending="summaryPending" :error="summaryError">
        <template v-if="summary">
          <dl class="flex flex-wrap gap-6 tabular-nums">
            <div><dt class="text-sm text-muted-foreground">Total</dt><dd>{{ summary.total }}</dd></div>
            <div><dt class="text-sm text-muted-foreground">Open</dt><dd>{{ summary.open }}</dd></div>
            <div><dt class="text-sm text-muted-foreground">Noise</dt><dd>{{ summary.noise }}</dd></div>
            <div v-for="(count, severity) in summary.by_severity" :key="severity">
              <dt><StateBadge :value="String(severity)" /></dt><dd>{{ count }}</dd>
            </div>
          </dl>
          <p class="mt-4 text-sm font-medium">Top rules by volume</p>
          <ul class="text-sm tabular-nums">
            <li v-for="rule in summary.by_rule.slice(0, 10)" :key="rule.key">
              <NuxtLink v-if="can('admin')" class="underline" :to="{ query: { tab: 'rules', edit: rule.key } }">{{ rule.key }}</NuxtLink>
              <span v-else>{{ rule.key }}</span>
              · {{ rule.noise }} of {{ rule.count }} marked as noise ({{ (100 * rule.noise / rule.count).toFixed(1) }}%)
            </li>
          </ul>
        </template>
      </LoadState>
    </CardContent>
  </Card>
  <Card>
    <CardContent>
      <LoadState
        :pending="pending" :error="periodError || error" :empty="!data?.length"
        empty-text="No events match these filters. Try a different period or state."
      >
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Started</TableHead>
              <TableHead>Severity</TableHead>
              <TableHead>State</TableHead>
              <TableHead>Summary</TableHead>
              <TableHead>Rule</TableHead>
              <TableHead>Server</TableHead>
              <TableHead><span class="sr-only">Actions</span></TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            <TableRow v-for="e in data" :key="e.id">
              <TableCell class="whitespace-nowrap" :title="fmtDate(e.started_at)">{{ ago(e.started_at) }}</TableCell>
              <TableCell><StateBadge :value="e.severity" /></TableCell>
              <TableCell>
                <StateBadge :value="e.state" />
                <Badge v-if="e.noise" variant="secondary" class="ml-1">noise</Badge>
              </TableCell>
              <TableCell class="max-w-md whitespace-normal">
                <NuxtLink v-if="!fleet || (e.server_id && e.server_id !== 'central')" class="underline underline-offset-4"
                  :to="{ path: '/servers/' + (fleet ? encodeURIComponent(e.server_id) : 'local'), query: { incident: e.started_at } }">
                  {{ e.summary }}
                </NuxtLink>
                <span v-else>{{ e.summary }}</span>
                <span v-if="e.acked_by" class="block text-xs text-muted-foreground">
                  acked by {{ e.acked_by }} {{ ago(e.acked_at) }}
                </span>
              </TableCell>
              <TableCell class="font-mono text-xs">{{ e.rule_id }}</TableCell>
              <TableCell>{{ e.server_id || '-' }}</TableCell>
              <TableCell class="whitespace-nowrap text-right">
                <template v-if="can('admin')">
                  <Button v-if="e.state === 'firing'" variant="outline" size="sm" @click="act(e, 'ack')">
                    Acknowledge
                  </Button>
                  <Button variant="ghost" size="sm" @click="act(e, 'noise')">{{ e.noise ? 'Undo noise' : 'Mark as noise' }}</Button>
                  <Button as-child variant="ghost" size="sm">
                    <NuxtLink :to="{ query: { tab: 'silences', rule: e.rule_id, server: e.server_id, for: '1h' } }">
                      Silence
                    </NuxtLink>
                  </Button>
                </template>
              </TableCell>
            </TableRow>
          </TableBody>
        </Table>
      </LoadState>
    </CardContent>
  </Card>
</template>
