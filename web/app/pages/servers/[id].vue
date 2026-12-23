<script setup lang="ts">
import { useIntervalFn, useLocalStorage } from '@vueuse/core'
import { dataGaps } from '~/lib/insights'
import type { Cert, Flow, Line, Proc, Series, Snapshot } from '~/types/models'

const route = useRoute()
const id = computed(() => String(route.params.id))
const local = computed(() => id.value === 'local')
const live = useLive()
useHead({ title: 'Server · Kurogane' })

const ranges = { '1h': '', '6h': '1m', '24h': '5m', '7d': '30m' } as const
type Range = keyof typeof ranges
const range = ref<Range>('1h')
const comparison = ref('off')
watch(range, value => {
  if (value === '7d' && comparison.value === 'day') comparison.value = 'off'
})
const incident = computed(() => when(String(route.query.incident || ''))?.getTime())
const timelineOpen = ref(false)
const capacityOpen = ref(false)
const markers = shallowRef<number[]>([])
const period = computed(() => {
  const focus = incident.value
  if (focus) return { from: new Date(focus - 1800000).toISOString(), to: new Date(focus + 1800000).toISOString(), step: '1m' }
  let from: string = range.value
  if (from === '7d' && !local.value) from = '168h'
  return { from, step: ranges[range.value] }
})
const historyPath = computed(() => local.value ? '/metrics/history' : `/servers/${encodeURIComponent(id.value)}/metrics/history`)
watch([id, period, timelineOpen], () => { markers.value = [] })

const NAMES = [
  'cpu.total_pct',
  'cpu.iowait_pct',
  'cpu.steal_pct',
  'load.1',
  'load.5',
  'load.15',
  'mem.used_pct',
  'swap.used_pct',
  'disk.used_pct',
  'diskio.read_bps',
  'diskio.write_bps',
  'net.rx_bps',
  'net.tx_bps',
  'net.tcp.established',
  'net.tcp.syn_recv',
  'net.tcp.time_wait',
  'net.tcp.close_wait',
  'net.new_conns_ps',
  'redis.memory_used_bytes',
  'redis.ops_ps',
  'redis.hit_ratio',
  'redis.clients',
]

const {
  data: history,
  pending,
  error,
  refresh,
} = useAsyncData(
  () => `hist.${id.value}.${range.value}.${incident.value || 0}`,
  async () => {
    const r = await api.get(historyPath.value, { query: { names: NAMES.join(','), ...period.value } })
    return { from: Date.parse(r.from), to: Date.parse(r.to), series: list<Series>(r, 'series') }
  },
  { watch: [period, id] },
)
const hist = computed(() => history.value?.series)
const gaps = computed(() => {
  const current = history.value
  if (!current) return []
  const cpu = current.series.find(s => s.metric === 'cpu.total_pct')
  const step = ({ '5m': 300000, '30m': 1800000 } as Record<string, number>)[period.value.step] || 60000
  return dataGaps(cpu?.points || [], current.from, current.to, step)
})
const { data: prior, error: priorError, pending: comparing } = useAsyncData(
  'history.previous',
  async () => {
    const current = history.value
    if (!current || comparison.value === 'off') return null
    const offset = (comparison.value === 'day' ? 1 : 7) * 86400000
    const from = new Date(current.from - offset).toISOString()
    const to = new Date(current.to - offset).toISOString()
    const res = await api.get(historyPath.value, { query: { names: NAMES.join(','), from, to, step: period.value.step || '1m' } })
    return { offset, series: list<Series>(res, 'series') }
  },
  { watch: [history, comparison] },
)
useIntervalFn(() => { if (!incident.value && comparison.value === 'off') refresh() }, 30_000)
watch(comparison, mode => { if (mode === 'off' && !incident.value) refresh() })

// fleet server: details come from /servers/{id}; local: the live snapshot
const { data: remote } = useAsyncData(
  () => `server.${id.value}`,
  async () => (local.value ? null : await api.get(`/servers/${encodeURIComponent(id.value)}`)),
  { watch: [id] },
)
const snap = computed<Snapshot | null>(() => (local.value ? live.snap.value : null))
const title = computed(() =>
  local.value
    ? snap.value?.system?.hostname || 'This server'
    : remote.value?.name || id.value,
)

const { data: sessions, error: sErr } = useAsyncData(
  () => `sessions.${id.value}`,
  async () => (local.value ? list(await api.get('/ssh/sessions'), 'sessions') : []),
  { watch: [id] },
)

function lines(series: Series[], offset: number, metrics: string[], label?: string, names?: Record<string, string>): Line[] {
  const out: (Line & { k: string })[] = []
  for (const s of series) {
    const i = metrics.indexOf(s.metric)
    if (i < 0) continue
    const base = names?.[s.metric] ?? s.metric
    const l = (label && s.labels?.[label]) || ''
    out.push({
      k: `${l}\u0000${String(i).padStart(2, '0')}`,
      name: [l, base, offset ? 'previous' : ''].filter(Boolean).join(' '),
      comparison: !!offset,
      data: s.points.map(p => [p[0] + offset, p[1]]),
    })
  }
  // stable order (label, then the listed metric order) so a series keeps its color between refreshes
  return out.sort((a, b) => a.k.localeCompare(b.k))
}
function pick(metrics: string[], label?: string, names?: Record<string, string>): Line[] {
  const current = lines(hist.value || [], 0, metrics, label, names)
  if (comparison.value === 'off' || !prior.value || comparing.value) return current
  return [...current.slice(0, 8), ...lines(prior.value.series, prior.value.offset, metrics, label, names).slice(0, 8)]
}
const charts = computed(
  () =>
    ([
      {
        title: 'CPU',
        unit: 'pct',
        lines: pick(['cpu.total_pct', 'cpu.iowait_pct', 'cpu.steal_pct'], undefined, {
          'cpu.total_pct': 'total',
          'cpu.iowait_pct': 'iowait',
          'cpu.steal_pct': 'steal',
        }),
      },
      { title: 'Load average', unit: 'num', lines: pick(['load.1', 'load.5', 'load.15']) },
      {
        title: 'Memory and swap used',
        unit: 'pct',
        lines: pick(['mem.used_pct', 'swap.used_pct'], undefined, {
          'mem.used_pct': 'memory',
          'swap.used_pct': 'swap',
        }),
      },
      { title: 'Disk used per mount', unit: 'pct', lines: pick(['disk.used_pct'], 'mount', { 'disk.used_pct': '' }) },
      {
        title: 'Disk I/O',
        unit: 'bps',
        lines: pick(['diskio.read_bps', 'diskio.write_bps'], 'dev', {
          'diskio.read_bps': 'read',
          'diskio.write_bps': 'write',
        }),
      },
      {
        title: 'Network per interface',
        unit: 'bps',
        lines: pick(['net.rx_bps', 'net.tx_bps'], 'iface', { 'net.rx_bps': 'rx', 'net.tx_bps': 'tx' }),
      },
      {
        title: 'TCP connection states',
        unit: 'num',
        lines: pick(['net.tcp.established', 'net.tcp.syn_recv', 'net.tcp.time_wait', 'net.tcp.close_wait']),
      },
      { title: 'New connections per second', unit: 'num', lines: pick(['net.new_conns_ps']) },
      // Redis charts appear only on servers that report Redis
      { title: 'Redis memory', unit: 'bytes', lines: pick(['redis.memory_used_bytes'], 'instance', { 'redis.memory_used_bytes': '' }) },
      { title: 'Redis operations per second', unit: 'num', lines: pick(['redis.ops_ps'], 'instance', { 'redis.ops_ps': '' }) },
      { title: 'Redis hit ratio', unit: 'pct', lines: pick(['redis.hit_ratio'], 'instance', { 'redis.hit_ratio': '' }) },
      { title: 'Redis clients', unit: 'num', lines: pick(['redis.clients'], 'instance', { 'redis.clients': '' }) },
    ] as const).filter(c => !c.title.startsWith('Redis') || c.lines.length),
)

// charts shown at full width, remembered per browser; the change animates where View Transitions are supported
const wideCharts = useLocalStorage<string[]>('krgn.wide-charts', [])
function isWide(title: string) {
  return wideCharts.value.includes(title)
}
function setWide(title: string, on: boolean) {
  const apply = async () => {
    wideCharts.value = on ? [...wideCharts.value.filter(t => t !== title), title] : wideCharts.value.filter(t => t !== title)
    await nextTick()
  }
  const reduced = window.matchMedia?.('(prefers-reduced-motion: reduce)').matches
  const vt = (document as Document & { startViewTransition?: (cb: () => Promise<void>) => unknown }).startViewTransition
  if (vt && !reduced) vt.call(document, apply)
  else void apply()
}

const procTab = ref('cpu')
const procs = computed<Proc[]>(() => (procTab.value === 'cpu' ? snap.value?.top_cpu : snap.value?.top_mem) || [])
const flowTab = ref('tcp')
const flows = computed<Flow[]>(
  () => (flowTab.value === 'tcp' ? snap.value?.conns?.top_flows : snap.value?.conns?.top_http_flows) || [],
)
const flowEmpty = computed(() => {
  if (!snap.value) return 'No connection data yet.'
  if (flowTab.value === 'tcp') return 'No inbound TCP connections from remote addresses right now.'
  return 'No HTTP requests in the last interval. Requests are read from collector.nginx_log.'
})

// soonest expiry first; unreadable files last
const certs = computed<Cert[]>(() =>
  [...(snap.value?.certs || [])].sort(
    (a, b) => Number(!!a.error) - Number(!!b.error) || a.days_left - b.days_left || a.name.localeCompare(b.name),
  ),
)
const rescanning = ref(false)
async function rescan() {
  rescanning.value = true
  // the next live snapshot (within one collection interval) carries the new scan
  await run(() => api.post('/certs/rescan'), 'Certificates rescanned')
  rescanning.value = false
}
function certNote(c: Cert) {
  if (c.error) return c.error
  const n: string[] = []
  if (c.stale) n.push(`port ${c.served_port} serves an older copy (until ${when(c.served_not_after)?.toLocaleDateString() ?? '-'}): reload the web server`)
  if (c.key_type === 'RSA' && (c.key_bits || 0) < 2048) n.push(`RSA ${c.key_bits} bits`)
  if (/sha1|md5/i.test(c.sig_alg || '')) n.push(`signed with ${c.sig_alg}`)
  return n.join(' · ')
}

async function kill(pid: number) {
  await run(() => api.del(`/ssh/sessions/${pid}`), `Session ${pid} killed`)
  refreshNuxtData(`sessions.${id.value}`)
}
</script>

<template>
  <div class="flex flex-wrap items-center justify-between gap-3">
    <div>
      <h1 class="text-2xl font-semibold">{{ title }}</h1>
      <p v-if="snap?.system" class="text-sm text-muted-foreground">
        {{ snap.system.os }} · {{ snap.system.kernel }} · {{ snap.system.cpus }} CPUs ·
        {{ bytes(snap.system.mem_total) }} RAM
      </p>
      <p v-else-if="remote" class="text-sm text-muted-foreground">
        {{ remote.os }} · {{ remote.kernel }} · agent {{ remote.agent_version }} · last seen {{ ago(remote.last_seen) }}
      </p>
    </div>
    <div class="flex flex-wrap items-center gap-2">
      <Button
        v-if="!incident" variant="outline" size="sm" class="aria-expanded:bg-accent"
        :aria-expanded="timelineOpen" @click="timelineOpen = !timelineOpen"
      >
        Incident timeline
      </Button>
      <Button
        variant="outline" size="sm" class="aria-expanded:bg-accent"
        :aria-expanded="capacityOpen" @click="capacityOpen = !capacityOpen"
      >
        Capacity and uptime
      </Button>
    </div>
  </div>

  <UsageSummary :id="id" />
  <div class="flex flex-wrap items-center justify-between gap-3">
    <h2 class="text-lg font-semibold">Metric history</h2>
    <div class="flex flex-wrap items-center gap-2">
    <div class="w-48">
      <FormSelect v-model="comparison" label="Compare metric history" :options="[
        { value: 'off', label: 'No comparison' },
        ...(range !== '7d' || incident ? [{ value: 'day', label: 'Compare yesterday' }] : []),
        { value: 'week', label: 'Compare last week' },
      ]" />
    </div>
    <Button v-if="incident" as-child variant="outline" size="sm">
      <NuxtLink :to="{ query: {} }">Return to live history</NuxtLink>
    </Button>
    <Tabs v-else v-model="range">
      <TabsList aria-label="Chart time range">
        <TabsTrigger v-for="(_, r) in ranges" :key="r" :value="r">{{ r }}</TabsTrigger>
      </TabsList>
    </Tabs>
    </div>
  </div>

  <p v-if="comparison !== 'off'" role="status" class="text-sm text-muted-foreground">
    <template v-if="comparing">Loading comparison…</template>
    <template v-else-if="priorError">{{ errMsg(priorError) }}</template>
    <template v-else-if="!prior?.series.some(s => s.points.length)">No samples in the comparison period.</template>
    <template v-else>Dashed lines show {{ comparison === 'day' ? '24 hours' : '7 days' }} earlier.</template>
    Live chart updates pause during comparison.
  </p>
  <details v-if="gaps.length && !pending && !error" class="text-sm">
    <summary class="cursor-pointer text-warn">Gaps in CPU history ({{ gaps.length }})</summary>
    <p v-for="[from, to] in gaps" :key="from">
      {{ fmtDate(new Date(from).toISOString()) }} to {{ fmtDate(new Date(to).toISOString()) }} · {{ Math.round((to - from) / 60000) }} min
    </p>
  </details>
  <LazyCapacityReport v-if="capacityOpen" :key="id" :path="historyPath" />
  <LazyIncidentTimeline
    v-if="timelineOpen || incident" :key="`${id}.${range}.${incident}`" :server="id" :period="period"
    :series="hist || []" @markers="markers = $event"
  />
  <Alert v-if="error" variant="destructive">
    <AlertDescription>{{ errMsg(error) }}</AlertDescription>
  </Alert>

  <section aria-label="Charts" class="grid gap-4 lg:grid-flow-dense lg:grid-cols-2">
    <MetricChart
      v-for="c in charts"
      :key="c.title"
      :title="c.title"
      :unit="c.unit"
      :lines="c.lines"
      :markers="markers"
      :loading="pending"
      expandable
      :wide="isWide(c.title)"
      :class="{ 'lg:col-span-2': isWide(c.title) }"
      @update:wide="v => setWide(c.title, v)"
    />
  </section>

  <!-- services and processes come from the local snapshot; the central server keeps only time series -->
  <div v-if="local" class="grid gap-4 lg:grid-cols-2">
    <Card>
      <CardHeader><CardTitle>Services</CardTitle></CardHeader>
      <CardContent>
        <p v-if="!snap?.services?.length" class="text-sm text-muted-foreground">
          No watched services. Add units to collector.watch_services.
        </p>
        <ul v-else class="divide-y text-sm">
          <li v-for="x in snap.services" :key="x.unit" class="flex items-center justify-between py-2">
            <span class="font-mono">{{ x.unit }}</span>
            <span class="flex items-center gap-2">
              <span class="text-xs text-muted-foreground">{{ x.sub }}</span>
              <StateBadge :value="x.active" />
            </span>
          </li>
        </ul>
      </CardContent>
    </Card>

    <Card>
      <CardHeader class="flex flex-row items-center justify-between">
        <CardTitle>Top processes</CardTitle>
        <Tabs v-model="procTab">
          <TabsList aria-label="Sort processes by">
            <TabsTrigger value="cpu">CPU</TabsTrigger>
            <TabsTrigger value="mem">Memory</TabsTrigger>
          </TabsList>
        </Tabs>
      </CardHeader>
      <CardContent>
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>PID</TableHead>
              <TableHead>Name</TableHead>
              <TableHead>User</TableHead>
              <TableHead class="text-right">CPU</TableHead>
              <TableHead class="text-right">RSS</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            <TableRow v-for="p in procs" :key="p.pid">
              <TableCell class="tabular-nums">{{ p.pid }}</TableCell>
              <TableCell class="max-w-48 truncate" :title="p.cmd">{{ p.name }}</TableCell>
              <TableCell>{{ p.user }}</TableCell>
              <TableCell class="text-right tabular-nums">{{ pct(p.cpu_pct) }}</TableCell>
              <TableCell class="text-right tabular-nums">{{ bytes(p.rss) }}</TableCell>
            </TableRow>
            <TableEmpty v-if="!procs.length" :colspan="5">No process data yet.</TableEmpty>
          </TableBody>
        </Table>
      </CardContent>
    </Card>
  </div>

  <Card v-if="local">
    <CardHeader class="flex flex-row items-center justify-between">
      <CardTitle>Top connections</CardTitle>
      <Tabs v-model="flowTab">
        <TabsList aria-label="Connection source">
          <TabsTrigger value="tcp">TCP</TabsTrigger>
          <TabsTrigger value="http">HTTP</TabsTrigger>
        </TabsList>
      </Tabs>
    </CardHeader>
    <CardContent>
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>Source IP</TableHead>
            <TableHead>{{ flowTab === 'tcp' ? 'Local port' : 'Request' }}</TableHead>
            <TableHead class="text-right">{{ flowTab === 'tcp' ? 'Connections' : 'Requests' }}</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          <TableRow v-for="f in flows" :key="f.ip + f.dest">
            <TableCell class="font-mono text-xs">
              {{ f.ip }}
              <span v-if="f.cloudflare" class="ml-2 font-sans text-muted-foreground">Cloudflare</span>
            </TableCell>
            <TableCell class="max-w-96 whitespace-normal break-all font-mono text-xs">{{ f.dest }}</TableCell>
            <TableCell class="text-right tabular-nums">{{ f.count }}</TableCell>
          </TableRow>
          <TableEmpty v-if="!flows.length" :colspan="3" class="whitespace-normal text-center">
            {{ flowEmpty }}
          </TableEmpty>
        </TableBody>
      </Table>
    </CardContent>
  </Card>

  <section v-if="local && snap?.redis?.length" aria-label="Redis" class="grid gap-4 xl:grid-cols-2">
    <RedisCard v-for="r in snap.redis" :key="r.name" :r="r" />
  </section>

  <Card v-if="local">
    <CardHeader class="flex flex-row items-center justify-between">
      <CardTitle>TLS certificates</CardTitle>
      <Button variant="outline" size="sm" :disabled="rescanning" @click="rescan">
        {{ rescanning ? 'Scanning…' : 'Rescan' }}
      </Button>
    </CardHeader>
    <CardContent>
      <p v-if="!certs.length" class="text-sm text-muted-foreground">
        No certificates found. Let's Encrypt and nginx ssl_certificate files are found automatically; add other PEM
        files to collector.certs.paths.
      </p>
      <Table v-else>
        <TableHeader>
          <TableRow>
            <TableHead>Name</TableHead>
            <TableHead>Expires</TableHead>
            <TableHead>Issuer</TableHead>
            <TableHead>Served</TableHead>
            <TableHead class="text-right">State</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          <TableRow v-for="c in certs" :key="c.name">
            <TableCell class="max-w-72">
              <div class="truncate font-mono" :title="c.dns_names?.join(', ')">{{ c.name }}</div>
              <div class="truncate text-xs text-muted-foreground" :title="c.path">{{ c.origin }} · {{ c.path || 'no file found' }}</div>
              <div v-if="certNote(c)" class="text-xs whitespace-normal break-words text-warn">{{ certNote(c) }}</div>
            </TableCell>
            <TableCell class="whitespace-nowrap tabular-nums">
              <div>{{ c.error ? '-' : daysLeft(c.days_left) }}</div>
              <div class="text-xs text-muted-foreground">{{ c.error ? '' : fmtDate(c.not_after) }}</div>
            </TableCell>
            <TableCell class="max-w-48 truncate" :title="c.issuer">{{ c.issuer || '-' }}</TableCell>
            <TableCell class="tabular-nums">{{ c.served_port ? `:${c.served_port}` : '-' }}</TableCell>
            <TableCell class="text-right"><StateBadge :value="certState(c)" /></TableCell>
          </TableRow>
        </TableBody>
      </Table>
    </CardContent>
  </Card>

  <Card v-if="local">
    <CardHeader><CardTitle>SSH sessions</CardTitle></CardHeader>
    <CardContent><LoadState :error="sErr"><SshSessionsTable :rows="sessions || []" @kill="kill" /></LoadState></CardContent>
  </Card>
</template>
