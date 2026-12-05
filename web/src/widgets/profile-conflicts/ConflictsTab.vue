<script setup>
import { computed, onUnmounted, ref, watch } from 'vue'
import EmptyState from '../../shared/ui/EmptyState.vue'
import ErrorBanner from '../../shared/ui/ErrorBanner.vue'
import UiIcon from '../../shared/ui/UiIcon.vue'
import TextDiffViewer from '../../shared/ui/TextDiffViewer.vue'
import ConflictRecoveryCard from './ConflictRecoveryCard.vue'
import { buildConflictDownloadUrl, fetchConflictDiff, listConflicts, resolveConflict } from '../../features/resolve-conflicts/conflicts.js'
import { pushToast } from '../../shared/ui/useToasts.js'
import { useProfileActivity } from '../../entities/profile/useProfileActivity.js'
import { useI18n } from '../../shared/i18n/index.js'
import { translateApiError } from '../../shared/lib/errors.js'
import {
  decodeHexToBytes,
  decodeHexToText,
  formatBytes,
  formatTimestamp,
  isProbablyBinary,
} from '../../shared/lib/format.js'

const { t } = useI18n()

const props = defineProps({
  profile: { type: String, required: true },
})

const emit = defineEmits(['updated', 'count'])

const groups = ref([])
const selectedIndex = ref(0)
const selectedArtifact = ref('')
const diffData = ref(null)
const dryRunPreview = ref(null)
const loading = ref(false)
const loaded = ref(false)
const busy = ref(false)
const recoveryRevision = ref(0)
const error = ref(null)
const { blockedReason } = useProfileActivity(() => props.profile)
let listController = null
let diffController = null
let listRequestId = 0
let diffRequestId = 0

const activeGroup = computed(() => groups.value[selectedIndex.value] || null)
const artifacts = computed(() => activeGroup.value?.artifacts || [])
const isDirectoryConflict = computed(() => Boolean(activeGroup.value?.canonical_is_directory))
const canonicalExists = computed(() => activeGroup.value?.canonical_exists !== false)

const canonicalBytes = computed(() =>
  decodeHexToBytes(diffData.value?.canonical_hex || diffData.value?.canonical?.hex || '')
)
const artifactBytes = computed(() =>
  decodeHexToBytes(diffData.value?.artifact_hex || diffData.value?.artifact?.hex || '')
)
const hasArtifactPreview = computed(
  () => Boolean(diffData.value?.artifact || diffData.value?.artifact_hex || diffData.value?.artifact_size != null)
)
const isBinary = computed(
  () => isProbablyBinary(canonicalBytes.value) || isProbablyBinary(artifactBytes.value)
)

async function loadConflicts() {
  const profile = props.profile
  if (!profile) return
  listController?.abort()
  diffController?.abort()
  listController = new AbortController()
  const { signal } = listController
  const reqId = ++listRequestId
  ++diffRequestId
  loading.value = true
  error.value = null
  diffData.value = null
  dryRunPreview.value = null
  try {
    const res = await listConflicts(profile, { signal })
    if (signal.aborted || reqId !== listRequestId || profile !== props.profile) return
    const nextGroups = Array.isArray(res?.groups)
      ? res.groups
      : Array.isArray(res?.conflicts)
        ? res.conflicts
        : []
    groups.value = nextGroups
    loaded.value = true
    selectedIndex.value = 0
    emit('count', nextGroups.length)
    pickFirstArtifact()
  } catch (err) {
    if (signal.aborted || err?.name === 'AbortError' || reqId !== listRequestId || profile !== props.profile) return
    groups.value = []
    loaded.value = false
    error.value = translateApiError(err, t, 'errors.generic')
  } finally {
    if (reqId === listRequestId && profile === props.profile) {
      loading.value = false
    }
  }
}

function pickFirstArtifact() {
  error.value = null
  dryRunPreview.value = null
  const first = artifacts.value[0]
  selectedArtifact.value = first ? first.path || first.artifact_path || first : ''
  if (activeGroup.value && selectedArtifact.value) {
    loadDiff()
  } else {
    diffController?.abort()
    ++diffRequestId
    diffData.value = null
  }
}

async function loadDiff() {
  const profile = props.profile
  const group = activeGroup.value
  const artifact = selectedArtifact.value
  if (!group || !artifact) return
  diffController?.abort()
  diffController = new AbortController()
  const { signal } = diffController
  const reqId = ++diffRequestId
  error.value = null
  diffData.value = null
  dryRunPreview.value = null
  try {
    const data = await fetchConflictDiff(profile, {
      path: group.canonical_path || group.path,
      artifact,
      signal,
    })
    if (signal.aborted || reqId !== diffRequestId || profile !== props.profile || artifact !== selectedArtifact.value) return
    diffData.value = data
  } catch (err) {
    if (signal.aborted || err?.name === 'AbortError' || reqId !== diffRequestId || profile !== props.profile || artifact !== selectedArtifact.value) return
    error.value = translateApiError(err, t, 'errors.generic')
  }
}

async function handleResolve(choice, dryRun) {
  if (!activeGroup.value || busy.value || blockedReason.value) return
  if (choice === 'keep_canonical' && !canonicalExists.value) return
  busy.value = true
  error.value = null
  try {
    const targetPath = activeGroup.value.canonical_path || activeGroup.value.path
    const res = await resolveConflict(props.profile, {
      path: targetPath,
      choice,
      artifact: choice === 'keep_artifact' ? selectedArtifact.value : undefined,
      dryRun,
    })
    if (dryRun) {
      dryRunPreview.value = { choice, ...res }
    } else {
      const recovery = res?.recovery_directory
      if (recovery) ++recoveryRevision.value
      pushToast(
        recovery
          ? t('conflicts.recoveryMovedNotice', { dir: recovery })
          : `${t('conflicts.resolveSuccess')} (${targetPath})`,
        'ok'
      )
      emit('updated')
      await loadConflicts()
    }
  } catch (err) {
    error.value = translateApiError(err, t, 'errors.generic')
  } finally {
    busy.value = false
  }
}

watch(
  () => props.profile,
  () => {
    groups.value = []
    selectedIndex.value = 0
    selectedArtifact.value = ''
    diffData.value = null
    dryRunPreview.value = null
    error.value = null
    loaded.value = false
    loadConflicts()
  },
  { immediate: true }
)

onUnmounted(() => {
  listController?.abort()
  diffController?.abort()
})
</script>

<template>
  <div class="k-conflicts-layout">
  <ConflictRecoveryCard :key="profile" :profile="profile" :blocked-reason="blockedReason"
    :revision="recoveryRevision"
    @updated="emit('updated')" />
  <div v-if="loading && groups.length === 0" class="k-workspace-scroll">
    <div class="k-readable-canvas k-muted" role="status">{{ t('common.loading') }}</div>
  </div>

  <div v-else-if="error && groups.length === 0" class="k-workspace-scroll">
    <div class="k-readable-canvas k-stack">
      <ErrorBanner :error="error" fallback-key="errors.generic" />
      <div>
        <button type="button" class="k-btn k-btn--compact" @click="loadConflicts">{{ t('common.refresh') }}</button>
      </div>
    </div>
  </div>

  <div v-else-if="loaded && groups.length === 0" class="k-workspace-scroll">
    <div class="k-readable-canvas">
      <EmptyState icon="shield-check" :title="t('conflicts.emptyTitle')" :description="t('conflicts.emptyHint')" />
    </div>
  </div>

  <div v-else class="k-workspace-body">
    <aside class="k-sidebar-pane">
      <div class="k-sidebar-head">
        <div class="k-row k-row--between">
          <strong class="k-text-sm">{{ t('workspace.tab.conflicts') }} ({{ groups.length }})</strong>
          <button type="button" class="k-btn k-btn--ghost k-btn--compact" @click="loadConflicts">
            <UiIcon name="refresh-cw" :size="16" />
            <span>{{ t('common.refresh') }}</span>
          </button>
        </div>
      </div>

      <div class="k-sidebar-scroll">
        <button
          v-for="(g, idx) in groups"
          :key="g.canonical_path || g.path"
          type="button"
          class="k-list-row"
          :class="{ 'k-list-row--active': idx === selectedIndex }"
          @click="() => { selectedIndex = idx; pickFirstArtifact() }"
        >
          <span class="k-mono k-truncate">{{ g.canonical_path || g.path }}</span>
          <span class="k-faint k-text-xs">{{ (g.artifacts || []).length }}</span>
        </button>
      </div>
    </aside>

    <main class="k-main-pane">
      <div v-if="activeGroup" class="k-readable-canvas">
        <ErrorBanner v-if="error" :error="error" fallback-key="errors.generic" />

        <section class="k-card k-card-body k-stack">
          <div>
            <div class="k-faint k-text-sm">{{ t('conflicts.chooseCopy') }}</div>
            <strong class="k-mono">{{ activeGroup.canonical_path || activeGroup.path }}</strong>
          </div>

          <div class="k-field">
            <label class="k-field-label">{{ t('conflicts.copyLabel') }}</label>
            <select v-model="selectedArtifact" class="k-select k-mono" @change="loadDiff">
              <option v-for="art in artifacts" :key="art.path || art" :value="art.path || art">
                {{ art.path || art }} ({{ formatBytes(art.size) }}<template v-if="art.modified_at"> · {{ formatTimestamp(art.modified_at) }}</template>)
              </option>
            </select>
          </div>

          <div v-if="blockedReason" class="k-alert k-alert--info" role="status">{{ blockedReason }}</div>

          <div v-if="!canonicalExists && !isDirectoryConflict" class="k-alert k-alert--warn k-stack--sm" role="status">
            <strong class="k-row k-row--sm"><UiIcon name="triangle-alert" :size="16" /><span>{{ t('conflicts.canonicalAbsentTitle') }}</span></strong>
            <span>{{ t('conflicts.canonicalAbsentHint') }}</span>
          </div>

          <div v-if="isDirectoryConflict" class="k-alert k-alert--warn k-stack--sm" role="status">
            <strong class="k-row k-row--sm"><UiIcon name="triangle-alert" :size="16" /><span>{{ t('conflicts.canonicalIsDirTitle') }}</span></strong>
            <span>{{ t('conflicts.canonicalIsDirHint') }}</span>
            <span class="k-text-sm">{{ t('conflicts.directoryRecoveryHint') }}</span>
          </div>

          <div class="k-row k-row--wrap">
            <a v-if="selectedArtifact && !busy && !blockedReason" class="k-btn k-btn--compact"
              :href="buildConflictDownloadUrl(profile, { path: activeGroup.canonical_path || activeGroup.path, artifact: selectedArtifact })">
              <UiIcon name="download" :size="16" />
              <span>{{ t('conflicts.downloadCopy') }}</span>
            </a>
            <button
              type="button"
              class="k-btn k-btn--compact"
              :class="{ 'k-btn--primary': canonicalExists }"
              :disabled="busy || Boolean(blockedReason) || !canonicalExists"
              :title="!canonicalExists ? t('conflicts.canonicalAbsentHint') : undefined"
              @click="handleResolve('keep_canonical', false)"
            >
              <UiIcon name="check" :size="16" />
              <span>{{ t(isDirectoryConflict ? 'conflicts.keepCurrentDirectory' : 'conflicts.keepCurrent') }}</span>
            </button>
            <button
              type="button"
              class="k-btn k-btn--compact"
              :class="canonicalExists ? 'k-btn--danger' : 'k-btn--primary'"
              :disabled="busy || Boolean(blockedReason) || !selectedArtifact"
              @click="handleResolve('keep_artifact', false)"
            >
              <UiIcon name="copy" :size="16" />
              <span>{{ t(isDirectoryConflict ? 'conflicts.useFileMoveDirRecovery' : 'conflicts.keepArtifact') }}</span>
            </button>
            <button
              v-if="canonicalExists"
              type="button"
              class="k-btn k-btn--ghost k-btn--compact"
              :disabled="busy || Boolean(blockedReason)"
              @click="handleResolve('keep_canonical', true)"
            >
              <UiIcon name="flask-conical" :size="16" />
              <span>{{ t('common.preview') }}</span>
            </button>
            <button
              v-if="(isDirectoryConflict || !canonicalExists) && selectedArtifact"
              type="button"
              class="k-btn k-btn--ghost k-btn--compact"
              :disabled="busy || Boolean(blockedReason)"
              @click="handleResolve('keep_artifact', true)"
            >
              <UiIcon name="flask-conical" :size="16" />
              <span>{{ t('conflicts.previewAction') }}</span>
            </button>
          </div>

          <div v-if="dryRunPreview" class="k-alert k-alert--info k-text-sm" role="status">
            <strong>{{ t('conflicts.previewResultTitle') }}:</strong>
            <span>
              {{ dryRunPreview.removed_artifacts?.length ?? artifacts.length }} {{ t('conflicts.copyLabel').toLowerCase() }}
            </span>
            <span v-if="dryRunPreview.recovery_directory" class="k-mono">
              · {{ dryRunPreview.recovery_directory }}
            </span>
          </div>
        </section>

        <template v-if="diffData && isDirectoryConflict">
          <div class="k-alert k-alert--info k-text-sm">
            {{ t('conflicts.noCanonicalPreview') }}
          </div>
          <template v-if="hasArtifactPreview">
            <div v-if="isBinary" class="k-alert k-alert--info k-text-sm">
              {{ t('conflicts.copyLabel') }} · {{ formatBytes(diffData.artifact_size ?? diffData.artifact?.size ?? artifactBytes.length) }}
            </div>
            <TextDiffViewer
              v-else
              left-text=""
              :right-text="decodeHexToText(diffData.artifact_hex || diffData.artifact?.hex || '')"
              :left-label="t('conflicts.keepCurrentDirectory')"
              :right-label="t('conflicts.copyLabel')"
            />
          </template>
        </template>

        <template v-else-if="diffData">
          <div v-if="isBinary" class="k-alert k-alert--info">
            {{ t('conflicts.keepCurrent') }}: {{ formatBytes(diffData.canonical_size ?? diffData.canonical?.size ?? canonicalBytes.length) }}
            · {{ t('conflicts.copyLabel') }}: {{ formatBytes(diffData.artifact_size ?? diffData.artifact?.size ?? artifactBytes.length) }}
          </div>
          <TextDiffViewer
            v-else
            :left-text="decodeHexToText(diffData.canonical_hex || diffData.canonical?.hex || '')"
            :right-text="decodeHexToText(diffData.artifact_hex || diffData.artifact?.hex || '')"
            :left-label="canonicalExists ? t('conflicts.keepCurrent') : t('conflicts.canonicalAbsentLabel')"
            :right-label="t('conflicts.copyLabel')"
          />
        </template>
      </div>
    </main>
  </div>
  </div>
</template>

<style scoped>
.k-conflicts-layout {
  display: flex;
  flex: 1;
  flex-direction: column;
  min-block-size: 0;
  min-inline-size: 0;
}
</style>
