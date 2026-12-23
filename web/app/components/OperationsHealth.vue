<script setup lang="ts">
defineProps<{ docker?: boolean }>()
const backup = useAsyncData('backup.health', () => api.get('/backup/health'), { immediate: false })
const containers = useAsyncData('containers', () => api.get('/containers'), { immediate: false })
</script>

<template>
  <section aria-label="Operations" class="space-y-2 text-sm">
    <div class="flex flex-wrap items-center gap-3">
      <Button size="sm" variant="outline" :disabled="backup.pending.value" @click="backup.refresh()">Check backups</Button>
      <span v-if="backup.error.value" role="alert">{{ errMsg(backup.error.value) }}</span>
      <span v-else-if="backup.data.value" role="status">
        Backup: {{ backup.data.value.state }}
        <template v-if="backup.data.value.last_success"> · Last completed {{ fmtDate(backup.data.value.last_success) }}</template>
      </span>
      <Button v-if="docker" size="sm" variant="outline" :disabled="containers.pending.value" @click="containers.refresh()">
        {{ containers.data.value ? 'Refresh containers' : 'Check containers' }}
      </Button>
    </div>
    <p v-if="docker && containers.error.value" role="alert">{{ errMsg(containers.error.value) }}</p>
    <template v-else-if="docker && containers.data.value">
      <p v-if="!containers.data.value.length">No Docker containers.</p>
      <Table v-else>
        <TableHeader><TableRow><TableHead>Container</TableHead><TableHead>Image</TableHead><TableHead>State</TableHead><TableHead>Status</TableHead></TableRow></TableHeader>
        <TableBody>
          <TableRow v-for="c in containers.data.value" :key="c.name">
            <TableCell>{{ c.name }}</TableCell><TableCell>{{ c.image }}</TableCell>
            <TableCell>{{ c.state }}</TableCell><TableCell>{{ c.status }}</TableCell>
          </TableRow>
        </TableBody>
      </Table>
    </template>
  </section>
</template>
