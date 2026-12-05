<script setup>
import { computed, ref, watch } from 'vue'
import FileExplorerThumbnail from './FileExplorerThumbnail.vue'
import { buildLocalDownloadUrl, buildLocalThumbnailUrl, buildRemoteThumbnailUrl } from '../../entities/inspection/remote.js'
import { useI18n } from '../../shared/i18n/index.js'
import { formatBytes } from '../../shared/lib/format.js'
import { classifyFile, formatFileTypeLabel } from '../../shared/lib/fileTypes.js'

const { t } = useI18n()

const props = defineProps({
  items: { type: Array, required: true },
  selectedPath: { type: String, default: '' },
  view: { type: String, required: true },
  profile: { type: String, default: '' },
  local: { type: Boolean, default: false },
  commit: { type: String, default: '' },
  thumbRevisions: { type: Object, default: () => ({}) },
  savedThumbs: { type: Object, default: () => ({}) },
})
const emit = defineEmits(['select-item', 'open-folder'])

const MAX_CONCURRENT_REMOTE_THUMBS = 2
const MAX_KNOWN_LOADED_THUMBS = 512
const MAX_LOCAL_ORIGINAL_BYTES = 512 * 1024
const remoteLoadedHashes = new Set()

const rootRef = ref(null)
const failedThumbs = ref(new Set())
const localOriginals = ref(new Set())
const settledRemoteKeys = ref(new Set())
const sortKey = ref('')
const sortDir = ref('asc')

watch([() => props.profile, () => props.local, () => props.items, () => props.commit], () => {
  failedThumbs.value = new Set()
  localOriginals.value = new Set()
  settledRemoteKeys.value = new Set()
})

function thumbKey(item) {
  if (props.local) return item.path
  const rev = item.logical_hash ? (props.thumbRevisions[item.logical_hash] || 0) : 0
  return `${item.path}|${item.logical_hash || ''}|${props.commit || ''}|${rev}`
}

function thumbUrl(item) {
  if (!props.profile) return ''
  if (props.local) {
    return buildLocalThumbnailUrl(props.profile, item.path, 160)
  }
  if (item.logical_hash && props.savedThumbs[item.logical_hash]) {
    return props.savedThumbs[item.logical_hash]
  }
  return item.logical_hash
    ? buildRemoteThumbnailUrl(props.profile, {
        path: item.path,
        hash: item.logical_hash,
        commit: props.commit || undefined,
        size: 160,
        rev: props.thumbRevisions[item.logical_hash] || undefined,
      })
    : ''
}

const rows = computed(() => {
  let inFlight = 0
  return props.items.map((item) => {
    const info = classifyFile(item)
    const key = thumbKey(item)
    const canUseLocalOriginal = props.local && Boolean(props.profile) && info.previewKind === 'image' &&
      item.size > 0 && item.size <= MAX_LOCAL_ORIGINAL_BYTES
    const usingLocalOriginal = canUseLocalOriginal && (info.ext === 'svg' || localOriginals.value.has(key))
    const url = usingLocalOriginal
      ? buildLocalDownloadUrl(props.profile, item.path)
      : info.isThumbnailable ? thumbUrl(item) : ''
    const failed = failedThumbs.value.has(key)
    let allowed = Boolean(url) && !failed
    if (allowed && !props.local && !url.startsWith('data:')) {
      const hashKey = item.logical_hash ? `${props.profile}|${item.logical_hash}` : ''
      const loaded = Boolean(hashKey) && remoteLoadedHashes.has(hashKey)
      if (!loaded && !settledRemoteKeys.value.has(key)) {
        if (inFlight >= MAX_CONCURRENT_REMOTE_THUMBS) {
          allowed = false
        } else {
          inFlight++
        }
      }
    }
    return {
      item,
      info,
      typeLabel: formatFileTypeLabel(item, t),
      thumbUrl: url,
      thumbKey: key,
      canUseLocalOriginal,
      usingLocalOriginal,
      showThumb: allowed,
    }
  })
})

const sortedRows = computed(() => {
  if (props.view !== 'details' || !sortKey.value) return rows.value
  const factor = sortDir.value === 'desc' ? -1 : 1
  return [...rows.value].sort((a, b) => {
    const aDir = a.item.kind === 'directory' ? 0 : 1
    const bDir = b.item.kind === 'directory' ? 0 : 1
    if (aDir !== bDir) return aDir - bDir
    let cmp = 0
    if (sortKey.value === 'size') {
      const sa = a.item.kind === 'file' ? Number(a.item.size || 0) : -1
      const sb = b.item.kind === 'file' ? Number(b.item.size || 0) : -1
      cmp = sa - sb
    } else if (sortKey.value === 'type') {
      cmp = a.typeLabel.localeCompare(b.typeLabel, undefined, { numeric: true })
    } else {
      cmp = a.item.name.localeCompare(b.item.name, undefined, { numeric: true })
    }
    if (cmp === 0) {
      cmp = a.item.name.localeCompare(b.item.name, undefined, { numeric: true })
    }
    return cmp * factor
  })
})

function toggleSort(column) {
  if (sortKey.value === column) {
    if (sortDir.value === 'asc') {
      sortDir.value = 'desc'
    } else {
      sortKey.value = ''
      sortDir.value = 'asc'
    }
  } else {
    sortKey.value = column
    sortDir.value = 'asc'
  }
}

function ariaSortFor(column) {
  if (sortKey.value !== column) return 'none'
  return sortDir.value === 'asc' ? 'ascending' : 'descending'
}

function recordRemoteLoadedHash(hash) {
  if (!props.profile || !hash) return
  const key = `${props.profile}|${hash}`
  if (remoteLoadedHashes.has(key)) remoteLoadedHashes.delete(key)
  remoteLoadedHashes.add(key)
  while (remoteLoadedHashes.size > MAX_KNOWN_LOADED_THUMBS) {
    const oldest = remoteLoadedHashes.values().next().value
    if (oldest === undefined) break
    remoteLoadedHashes.delete(oldest)
  }
}

function settleRemoteKey(row) {
  if (props.local || settledRemoteKeys.value.has(row.thumbKey)) return
  const next = new Set(settledRemoteKeys.value)
  next.add(row.thumbKey)
  settledRemoteKeys.value = next
}

function markThumbLoaded(row) {
  if (!props.local && row.item.logical_hash) {
    recordRemoteLoadedHash(row.item.logical_hash)
  }
  settleRemoteKey(row)
}

function markThumbFailed(row) {
  if (row.canUseLocalOriginal && !row.usingLocalOriginal) {
    localOriginals.value = new Set([...localOriginals.value, row.thumbKey])
    return
  }
  const next = new Set(failedThumbs.value)
  next.add(row.thumbKey)
  failedThumbs.value = next
  settleRemoteKey(row)
}

function activate(item) {
  if (item.kind === 'directory') {
    emit('open-folder', item.path)
  } else {
    emit('select-item', item)
  }
}

function focusRowAt(index) {
  const elements = rootRef.value?.querySelectorAll('tbody tr[data-entry-path]')
  if (!elements || !elements.length) return
  const clamped = Math.max(0, Math.min(index, elements.length - 1))
  elements[clamped]?.focus({ preventScroll: true })
}

function onTableRowKey(event, item, idx) {
  if (event.key === 'Enter' || event.key === ' ') {
    event.preventDefault()
    activate(item)
  } else if (event.key === 'ArrowDown') {
    event.preventDefault()
    focusRowAt(idx + 1)
  } else if (event.key === 'ArrowUp') {
    event.preventDefault()
    focusRowAt(idx - 1)
  } else if (event.key === 'Home') {
    event.preventDefault()
    focusRowAt(0)
  } else if (event.key === 'End') {
    event.preventDefault()
    focusRowAt(sortedRows.value.length - 1)
  }
}

function focusItem(path) {
  if (!rootRef.value || !path) return false
  const elements = rootRef.value.querySelectorAll('[data-entry-path]')
  for (const el of elements) {
    if (el.getAttribute('data-entry-path') === path) {
      el.focus({ preventScroll: true })
      return true
    }
  }
  return false
}

defineExpose({ focusItem })
</script>

<template>
  <div ref="rootRef" class="k-explorer">
    <table v-if="view === 'details' && sortedRows.length" class="k-explorer-table">
      <thead>
        <tr>
          <th scope="col" :aria-sort="ariaSortFor('name')">
            <button type="button" class="k-table-sort" @click="toggleSort('name')">
              {{ t('files.nameColumn') }}
              <span v-if="sortKey === 'name'" aria-hidden="true">{{ sortDir === 'asc' ? '↑' : '↓' }}</span>
            </button>
          </th>
          <th scope="col" :aria-sort="ariaSortFor('type')">
            <button type="button" class="k-table-sort" @click="toggleSort('type')">
              {{ t('files.typeColumn') }}
              <span v-if="sortKey === 'type'" aria-hidden="true">{{ sortDir === 'asc' ? '↑' : '↓' }}</span>
            </button>
          </th>
          <th scope="col" class="k-col-size" :aria-sort="ariaSortFor('size')">
            <button type="button" class="k-table-sort k-table-sort--end" @click="toggleSort('size')">
              {{ t('files.sizeColumn') }}
              <span v-if="sortKey === 'size'" aria-hidden="true">{{ sortDir === 'asc' ? '↑' : '↓' }}</span>
            </button>
          </th>
        </tr>
      </thead>
      <tbody>
        <tr
          v-for="(row, idx) in sortedRows"
          :key="row.item.path"
          tabindex="0"
          class="k-explorer-tr"
          :class="{ 'k-list-row--active': row.item.path === selectedPath }"
          :data-entry-path="row.item.path"
          :aria-selected="row.item.path === selectedPath ? 'true' : 'false'"
          :title="row.item.path"
          @click="activate(row.item)"
          @keydown="onTableRowKey($event, row.item, idx)"
        >
          <td>
            <span class="k-explorer-name">
              <FileExplorerThumbnail :row="row" @load="markThumbLoaded(row)" @error="markThumbFailed(row)" />
              <span class="k-explorer-label k-truncate">{{ row.item.name }}</span>
            </span>
          </td>
          <td class="k-faint k-text-xs">{{ row.typeLabel }}</td>
          <td class="k-faint k-mono k-text-xs k-col-size">{{ row.item.kind === 'file' ? formatBytes(row.item.size) : '—' }}</td>
        </tr>
      </tbody>
    </table>

    <div v-else :class="'k-explorer-' + view">
      <button
        v-for="row in rows"
        :key="row.item.path"
        type="button"
        class="k-list-row"
        :class="{ 'k-list-row--active': row.item.path === selectedPath }"
        :data-entry-path="row.item.path"
        :aria-pressed="row.item.path === selectedPath"
        :title="row.item.path"
        @click="activate(row.item)"
      >
        <span class="k-explorer-name">
          <FileExplorerThumbnail :row="row" :grid="view === 'icons'"
            @load="markThumbLoaded(row)" @error="markThumbFailed(row)" />
          <span class="k-explorer-label" :class="view === 'icons' ? 'k-clamp-2' : 'k-truncate'">{{ row.item.name }}</span>
        </span>
      </button>
    </div>
  </div>
</template>

<style scoped>
.k-explorer { padding: 4px; }

.k-explorer-table {
  width: 100%;
  border-collapse: collapse;
  table-layout: fixed;
}

.k-explorer-table thead th {
  text-align: left;
  padding: 2px 4px;
  border-bottom: 1px solid var(--k-border-subtle);
  font-size: 11.5px;
  font-weight: 600;
  color: var(--k-text-muted);
}

.k-explorer-table thead th:nth-child(2) {
  width: clamp(4.5rem, 16%, 9rem);
}

.k-explorer-table thead th:nth-child(3) {
  width: clamp(4.5rem, 17%, 8rem);
}

.k-table-sort {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  width: 100%;
  padding: 5px 4px;
  border: 0;
  background: transparent;
  color: inherit;
  font: inherit;
  cursor: pointer;
  text-align: left;
}

.k-table-sort:hover {
  color: var(--k-text);
}

.k-table-sort--end {
  justify-content: flex-end;
  text-align: right;
}

.k-explorer-tr {
  cursor: pointer;
}

.k-explorer-tr:hover {
  background: var(--k-hover);
}

.k-explorer-tr:focus-visible {
  outline: 1px solid var(--k-primary);
  outline-offset: -1px;
}

.k-explorer-tr td {
  padding: 6px 8px;
  border-bottom: 1px solid var(--k-border-subtle);
  vertical-align: middle;
}

.k-col-size {
  text-align: right;
}

.k-explorer-name {
  display: flex;
  align-items: center;
  min-width: 0;
  gap: 8px;
}

.k-explorer-icons {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(128px, 1fr));
  gap: 8px;
}

.k-explorer-icons .k-list-row {
  min-width: 0;
  justify-content: center;
  align-items: flex-start;
  padding: 10px 6px;
}

.k-explorer-icons .k-explorer-name {
  flex-direction: column;
  width: 100%;
  gap: 7px;
}

.k-clamp-2 {
  display: -webkit-box;
  max-width: 100%;
  -webkit-line-clamp: 2;
  -webkit-box-orient: vertical;
  overflow: hidden;
  text-align: center;
  overflow-wrap: anywhere;
  font-size: 12px;
  line-height: 1.3;
}
</style>
