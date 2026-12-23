<script setup lang="ts">
import { useLocalStorage } from '@vueuse/core'
import type { FleetWebServer, Server } from '~/types/models'

const props = defineProps<{ servers: Server[] }>()
const reference = ref(props.servers[0]?.id)
const { data, pending, error } = useAsyncData('compare.web', async () =>
  list<FleetWebServer>(await api.get('/fleet/sites'), 'servers'),
)
const rows = computed(() => props.servers.map(s => {
  const web = (data.value || []).filter(w => w.server_id === s.id)
    .map(w => [w.kind, w.version, w.config_ok ? 'valid' : 'invalid'].join(' ')).sort()
  return { id: s.id, name: s.name, values: [s.os, s.kernel, s.agent_version, s.tags?.slice().sort().join(', '),
    web.join(', '), s.grade && `${s.grade} (${Math.round(s.score)})`] }
}))
const fields = ['OS', 'Kernel', 'Agent', 'Tags', 'Web config', 'Hardening']
const baseline = useLocalStorage('krgn.baseline.' + useMe().value?.actor, { at: '', rows: [] as typeof rows.value })
const changes = computed(() => {
  const before = new Map(baseline.value.rows.map(r => [r.id, r]))
  const out: string[] = []
  for (const row of rows.value) {
    const old = before.get(row.id)
    if (!old) {
      out.push(row.name + ': new server')
      continue
    }
    before.delete(row.id)
    row.values.forEach((v, i) => {
      const prior = old.values[i]
      if ((prior || '') !== (v || ''))
        out.push(`${row.name} · ${fields[i]}: ${prior || 'Unknown'} → ${v || 'Unknown'}`)
    })
  }
  for (const r of before.values()) out.push(r.name + ': no longer listed')
  return out
})
const base = computed(() => rows.value.find(s => s.id === reference.value))
</script>

<template>
  <Card>
    <CardHeader>
      <CardTitle>Compare last reported configuration</CardTitle>
      <Label for="reference">Reference server</Label>
      <FormSelect id="reference" v-model="reference" :options="servers.map(s => ({ label: s.name, value: s.id }))" label="Reference server" />
      <p class="text-sm text-muted-foreground">Differences are bold. Missing reports are shown as unknown.</p>
      <p v-if="error" role="alert">{{ errMsg(error) }}</p>
    </CardHeader>
    <CardContent>
      <div v-if="!pending && !error" class="mb-4 space-y-2 text-sm">
        <template v-if="baseline.at">
          <p>Changes since {{ fmtDate(baseline.at) }}</p>
          <ul v-if="changes.length"><li v-for="change in changes" :key="change">{{ change }}</li></ul>
          <p v-else>No configuration changes.</p>
        </template>
        <Button size="sm" variant="outline" @click="baseline = { at: new Date().toISOString(), rows }">
          {{ baseline.at ? 'Replace browser baseline' : 'Save browser baseline' }}
        </Button>
      </div>
      <Table>
        <TableHeader><TableRow>
          <TableHead v-for="label in ['Server', ...fields]" :key="label">{{ label }}</TableHead>
        </TableRow></TableHeader>
        <TableBody>
          <TableRow v-for="row in rows" :key="row.id">
            <TableCell>{{ row.name }}</TableCell>
            <TableCell v-for="(value, i) in row.values" :key="i" :class="{ 'font-bold': base && value !== base.values[i] }">
              {{ value || (pending && i === 4 ? 'Loading…' : 'Unknown') }}
            </TableCell>
          </TableRow>
        </TableBody>
      </Table>
    </CardContent>
  </Card>
</template>
