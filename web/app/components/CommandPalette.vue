<script setup lang="ts">
import type { Server } from '~/types/models'

const props = defineProps<{ pages: { label: string; to: string }[] }>()
const emit = defineEmits<{ theme: [] }>()
const open = defineModel<boolean>('open')
const fleet = useFleet()
const { data, error } = useAsyncData('palette.servers', async () =>
  fleet.value ? list<Server>(await api.get('/servers'), 'servers') : [],
)
const query = ref('')
const active = ref(0)
const matches = computed(() => [
  ...props.pages,
  { label: 'Toggle light or dark theme', to: '' },
  { label: 'Manage alert rules', to: '/alerts?tab=rules' },
  { label: 'Manage silences', to: '/alerts?tab=silences' },
  ...(data.value || []).map(s => ({ label: 'Server: ' + s.name, to: '/servers/' + encodeURIComponent(s.id) })),
].filter(x => x.label.toLowerCase().includes(query.value.trim().toLowerCase())))
watch(matches, () => { active.value = 0 })
function move(delta: number) {
  const n = matches.value.length
  if (!n) return
  active.value = (active.value + delta + n) % n
  document.getElementById('command-' + active.value)?.scrollIntoView({ block: 'nearest' })
}
function choose(index: number) {
  const item = matches.value[index]
  if (!item) return
  open.value = false
  if (item.to) return navigateTo(item.to)
  emit('theme')
}
</script>

<template>
  <Dialog v-model:open="open">
    <DialogContent>
      <DialogHeader>
        <DialogTitle>Search</DialogTitle>
        <DialogDescription>Find a page, server or action. Use the arrow keys and Enter to select.</DialogDescription>
      </DialogHeader>
      <Input v-model="query" aria-label="Search commands" role="combobox" aria-controls="commands" aria-expanded="true"
        :aria-activedescendant="matches.length ? 'command-' + active : undefined"
        @keydown.down.prevent="move(1)" @keydown.up.prevent="move(-1)" @keydown.enter.prevent="choose(active)" />
      <p v-if="error" role="alert">{{ errMsg(error) }}</p>
      <p v-if="!matches.length" role="status">No matches.</p>
      <ul id="commands" role="listbox" aria-label="Results" class="max-h-[45vh] overflow-auto text-sm">
        <li v-for="(item, i) in matches" :id="'command-' + i" :key="item.to" role="option"
          :aria-selected="active === i" class="cursor-pointer rounded p-2 aria-selected:bg-accent"
          @pointermove="active = i" @click="choose(i)">{{ item.label }}</li>
      </ul>
    </DialogContent>
  </Dialog>
</template>
