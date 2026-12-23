<script setup lang="ts">
import { Star, X } from '@lucide/vue'
import { useLocalStorage } from '@vueuse/core'
import type { Server } from '~/types/models'

const props = defineProps<{ servers: Server[] }>()
const emit = defineEmits<{ refresh: [] }>()
const admin = can('admin')
const key = 'krgn.fleet.' + useMe().value?.actor
const favorites = useLocalStorage<string[]>(key + '.favorites', [])
const filters = useLocalStorage<{ name: string; search: string; starred: boolean }[]>(key + '.filters', [])
const search = ref('')
const starred = ref(false)
const name = ref('')
const selected = ref<string[]>([])
const mode = ref('add')
const tags = ref('')
const open = ref(false)
const busy = ref(false)
const visible = computed(() => {
  const term = search.value.toLowerCase().trim()
  const ids = new Set(favorites.value)
  return props.servers.filter(s => (!starred.value || ids.has(s.id)) &&
    [s.name, ...(s.tags || [])].some(x => x.toLowerCase().includes(term)))
    .sort((a, b) => Number(ids.has(b.id)) - Number(ids.has(a.id)))
})
watch(visible, rows => { selected.value = selected.value.filter(id => rows.some(s => s.id === id)) })
function toggle(ids: string[], id: string) {
  const i = ids.indexOf(id)
  if (i < 0) ids.push(id)
  else ids.splice(i, 1)
}
function save() {
  filters.value.push({ name: name.value, search: search.value, starred: starred.value })
  name.value = ''
}
async function update() {
  if (busy.value) return
  busy.value = true
  const body = { ids: selected.value, mode: mode.value, tags: [] as string[] }
  if (mode.value !== 'agent') body.tags = tags.value.split(',').map(t => t.trim()).filter(Boolean)
  const result = await run(() => api.post('/fleet/tags', body), 'Server tags updated')
  busy.value = false
  if (result === undefined) return
  selected.value = []
  tags.value = ''
  open.value = false
  emit('refresh')
}
</script>

<template>
  <div class="mb-3 flex flex-wrap items-center gap-2">
    <Input v-model="search" type="search" class="max-w-64" aria-label="Filter servers" placeholder="Server name or tag" />
    <Button variant="outline" :aria-pressed="starred" class="aria-pressed:bg-accent" @click="starred = !starred">Favorites only</Button>
    <template v-if="search.trim() || starred">
      <Input v-model.trim="name" class="max-w-40" aria-label="Filter name" placeholder="Filter name" maxlength="40" />
      <Button variant="outline" :disabled="!name || filters.some(f => f.name === name)" @click="save">Save filter</Button>
    </template>
    <Button v-if="selected.length" class="ml-auto" :disabled="selected.length > 100" @click="open = true">
      Edit tags ({{ selected.length }}/100)
    </Button>
  </div>
  <div v-if="filters.length" class="mb-3 flex flex-wrap gap-2">
    <div v-for="(f, i) in filters" :key="f.name" class="flex items-center rounded border">
      <Button variant="ghost" size="sm" @click="search = f.search; starred = f.starred">{{ f.name }}</Button>
      <Button variant="ghost" size="sm" :aria-label="'Remove filter ' + f.name" @click="filters.splice(i, 1)"><X /></Button>
    </div>
  </div>
  <p v-if="!visible.length" role="status" class="text-sm">No servers match these filters.</p>
  <Table>
    <TableHeader>
      <TableRow>
        <TableHead v-if="admin">Select</TableHead>
        <TableHead>Name</TableHead>
        <TableHead>Status</TableHead>
        <TableHead>CPU</TableHead>
        <TableHead>Memory</TableHead>
        <TableHead>Disk (max)</TableHead>
        <TableHead>Next cert expiry</TableHead>
        <TableHead>Redis</TableHead>
        <TableHead>Alerts</TableHead>
        <TableHead>Score</TableHead>
        <TableHead>Last seen</TableHead>
        <TableHead>Tags</TableHead>
      </TableRow>
    </TableHeader>
    <TableBody>
      <TableRow v-for="x in visible" :key="x.id">
        <TableCell v-if="admin">
          <Checkbox :aria-label="'Select ' + x.name" :model-value="selected.includes(x.id)" @update:model-value="toggle(selected, x.id)" />
        </TableCell>
        <TableCell>
          <Button size="icon" variant="ghost" :aria-label="'Favorite ' + x.name" :aria-pressed="favorites.includes(x.id)"
            @click="toggle(favorites, x.id)"><Star :class="{ 'fill-current': favorites.includes(x.id) }" /></Button>
          <NuxtLink :to="`/servers/${x.id}`" class="font-medium underline-offset-4 hover:underline">
            {{ x.name }}
          </NuxtLink>
        </TableCell>
        <TableCell><StateBadge :value="x.connected ? 'connected' : x.status || 'disconnected'" /></TableCell>
        <TableCell class="tabular-nums">{{ pct(x.latest?.cpu) }}</TableCell>
        <TableCell class="tabular-nums">{{ pct(x.latest?.mem) }}</TableCell>
        <TableCell class="tabular-nums">{{ pct(x.latest?.disk) }}</TableCell>
        <TableCell class="whitespace-nowrap tabular-nums">
          <span v-if="x.latest?.cert_days === undefined" class="text-muted-foreground">-</span>
          <span v-else :class="x.latest.cert_days < 3 ? 'text-crit' : x.latest.cert_days < 14 ? 'text-warn' : ''">
            {{ daysLeft(x.latest.cert_days) }}
          </span>
        </TableCell>
        <TableCell class="whitespace-nowrap tabular-nums">
          <span v-if="!x.latest?.redis_total" class="text-muted-foreground">-</span>
          <span v-else :class="(x.latest.redis_up ?? 0) < x.latest.redis_total ? 'text-crit' : ''">
            {{ x.latest.redis_up ?? 0 }}/{{ x.latest.redis_total }} up
          </span>
        </TableCell>
        <TableCell class="tabular-nums">{{ x.active_alerts || 0 }}</TableCell>
        <TableCell class="tabular-nums">{{ x.grade ? `${x.grade} · ${Math.round(x.score)}` : '-' }}</TableCell>
        <TableCell>{{ ago(x.last_seen) }}</TableCell>
        <TableCell>
          <span v-if="x.tags_managed" class="mr-1 text-xs text-muted-foreground">Managed</span>
          <Badge v-for="t in x.tags || []" :key="t" variant="secondary" class="mr-1">{{ t }}</Badge>
        </TableCell>
      </TableRow>
    </TableBody>
  </Table>
  <Dialog v-model:open="open">
    <DialogContent>
      <DialogHeader>
        <DialogTitle>Edit tags on {{ selected.length }} servers</DialogTitle>
        <DialogDescription>Adding or removing tags stops agent tag updates until you resume them.</DialogDescription>
      </DialogHeader>
      <p class="max-h-32 overflow-auto text-sm">{{ servers.filter(s => selected.includes(s.id)).map(s => s.name).join(', ') }}</p>
      <FormSelect v-model="mode" label="Tag action" :options="[
        { value: 'add', label: 'Add tags' }, { value: 'remove', label: 'Remove tags' },
        { value: 'agent', label: 'Resume agent updates on reconnect' },
      ]" />
      <Input v-if="mode !== 'agent'" v-model="tags" aria-label="Tags, comma separated" placeholder="prod, web" />
      <DialogFooter><Button :disabled="busy || !selected.length || (mode !== 'agent' && !tags.trim())" @click="update">Apply changes</Button></DialogFooter>
    </DialogContent>
  </Dialog>
</template>
