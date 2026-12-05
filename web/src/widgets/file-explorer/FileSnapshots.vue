<script setup>
import { computed } from 'vue'
import BaseModal from '../../shared/ui/BaseModal.vue'
import ErrorBanner from '../../shared/ui/ErrorBanner.vue'
import StatusBadge from '../../shared/ui/StatusBadge.vue'
import UiIcon from '../../shared/ui/UiIcon.vue'
import { useI18n } from '../../shared/i18n/index.js'
import { formatCommitVersionLabel, formatTimestamp, isMergeCommit, shortHash } from '../../shared/lib/format.js'

const { t } = useI18n()

const props = defineProps({
  vault: Boolean,
  locked: Boolean,
  paused: Boolean,
  snapshot: { type: Object, default: null },
  listedAt: { type: Number, default: null },
  loadingTree: Boolean,
  selected: { type: String, default: '' },
  versions: { type: Array, default: () => [] },
  loadingVersions: Boolean,
  versionError: { type: [String, Object, Error], default: '' },
})

const open = defineModel('open', { type: Boolean, default: false })
const emit = defineEmits(['load', 'select', 'restore'])

const heightCounts = computed(() => {
  const counts = new Map()
  for (const v of props.versions || []) {
    if (v?.height != null) {
      counts.set(v.height, (counts.get(v.height) || 0) + 1)
    }
  }
  return counts
})

const effectiveCreatedAt = computed(() => {
  const raw = props.snapshot?.created_at ?? props.snapshot?.created_at_unix
  if (raw) return raw
  const id = props.snapshot?.commit_id
  if (!id || !props.versions?.length) return 0
  const matched = props.versions.find((v) => (v.commit_id || v.id) === id)
  return matched?.created_at_unix ?? matched?.created_at ?? 0
})

function showSnapshots() {
  open.value = true
  emit('load')
}

function select(commit) {
  emit('select', commit)
  open.value = false
}
</script>

<template>
  <div class="k-file-snapshots">
    <div class="k-row k-row--wrap k-snapshot-context" role="status">
      <template v-if="vault">
        <strong>{{ t('files.snapshotInUse') }}</strong>
        <template v-if="snapshot?.commit_id">
          <code :title="snapshot.commit_id">{{ shortHash(snapshot.commit_id) }}</code>
          <span v-if="Number.isInteger(snapshot.height)" class="k-muted">v{{ snapshot.height }}</span>
          <span>{{ formatTimestamp(effectiveCreatedAt) }}</span>
        </template>
        <span v-else class="k-muted">
          {{ t(loadingTree ? 'common.loading' : snapshot ? 'files.noVaultSnapshot' : 'files.snapshotUnavailable') }}
        </span>
      </template>
      <template v-else>
        <strong>{{ t('files.localCurrent') }}</strong>
        <span v-if="listedAt" class="k-muted">{{ t('files.readAt', { time: formatTimestamp(listedAt) }) }}</span>
        <span v-if="paused" class="k-faint k-text-xs">· {{ t('files.localPausedNotice') }}</span>
        <span class="k-snapshot-reference">
          {{ t('files.localReference') }}
          <template v-if="snapshot?.commit_id">
            <code :title="snapshot.commit_id">{{ shortHash(snapshot.commit_id) }}</code>
            <span v-if="Number.isInteger(snapshot.height)">v{{ snapshot.height }}</span>
            <span>{{ formatTimestamp(effectiveCreatedAt) }}</span>
          </template>
          <span v-else>{{ t(loadingTree ? 'common.loading' : 'files.noLocalSnapshot') }}</span>
        </span>
      </template>
    </div>
    <div class="k-row k-snapshot-actions">
      <button type="button" class="k-btn k-btn--compact" aria-haspopup="dialog"
        :disabled="locked" :title="locked ? t('files.lockedListing') : undefined"
        @click="showSnapshots">
        <UiIcon name="camera" :size="16" />
        <span>{{ t('files.browseSnapshots') }}</span>
      </button>
      <button v-if="vault" type="button" class="k-btn k-btn--ghost k-btn--compact"
        :disabled="!snapshot?.commit_id || loadingTree" @click="emit('restore')">
        <UiIcon name="rotate-ccw" :size="16" />
        <span>{{ t('files.restore') }}</span>
      </button>
    </div>

    <BaseModal :open="open && !locked" :title="t('files.vaultSnapshots')" @close="open = false">
      <div class="k-stack--sm">
        <button type="button" class="k-list-row"
          :class="{ 'k-list-row--active': vault && !selected }"
          :aria-current="vault && !selected ? 'true' : undefined" @click="select('')">
          {{ t('files.latest') }}
        </button>
        <div v-if="versionError" class="k-stack--sm">
          <ErrorBanner :error="versionError" fallback-key="errors.generic" compact />
          <div>
            <button type="button" class="k-btn k-btn--compact" @click="emit('load')">{{ t('common.refresh') }}</button>
          </div>
        </div>
        <div v-if="loadingVersions" class="k-muted" role="status">{{ t('common.loading') }}</div>
        <p v-else-if="!versions.length && !versionError" class="k-muted">{{ t('files.noVaultSnapshot') }}</p>
        <button v-for="version in versions" :key="version.commit_id || version.id" type="button"
          class="k-list-row k-row--wrap"
          :class="{ 'k-list-row--active': vault && selected === (version.commit_id || version.id) }"
          :aria-current="vault && selected === (version.commit_id || version.id) ? 'true' : undefined"
          @click="select(version.commit_id || version.id)">
          <span class="k-row k-row--sm k-row--wrap">
            <span>{{ formatCommitVersionLabel(version, heightCounts) }} · </span>
            <code :title="version.commit_id || version.id">{{ shortHash(version.commit_id || version.id) }}</code>
            <StatusBadge v-if="isMergeCommit(version)" state="info" :label="t('history.mergeBadge')" />
          </span>
          <span class="k-muted k-text-xs">{{ formatTimestamp(version.created_at_unix ?? version.created_at) }}</span>
        </button>
      </div>
    </BaseModal>
  </div>
</template>

<style scoped>
.k-file-snapshots {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 5px 12px;
  margin-top: 6px;
  padding: 4px 6px 4px 8px;
  border: 1px solid var(--k-border-subtle);
  background: var(--k-surface-recessed);
  border-radius: var(--k-radius-xs);
  font-size: 12px;
}
.k-snapshot-context { gap: 5px 8px; min-width: 0; }
.k-snapshot-context code { color: var(--k-lavender); }
.k-snapshot-reference {
  display: inline-flex;
  flex-wrap: wrap;
  gap: 3px 7px;
  color: var(--k-text-muted);
}
.k-snapshot-actions { gap: 5px; }
</style>
