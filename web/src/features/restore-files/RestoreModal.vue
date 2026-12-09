<script setup>
import { computed, onUnmounted, ref, watch } from 'vue'
import BaseModal from '../../shared/ui/BaseModal.vue'
import ErrorBanner from '../../shared/ui/ErrorBanner.vue'
import UiIcon from '../../shared/ui/UiIcon.vue'
import { cancelJob, fetchJob } from '../../entities/job/maintenance.js'
import { restoreRemote } from '../../entities/inspection/remote.js'
import { useDaemonStream } from '../../entities/daemon/useDaemonStream.js'
import { useProfileActivity } from '../../entities/profile/useProfileActivity.js'
import { pushToast } from '../../shared/ui/useToasts.js'
import { useI18n } from '../../shared/i18n/index.js'
import { translateApiError } from '../../shared/lib/errors.js'
import { formatBytes, formatDuration, shortHash } from '../../shared/lib/format.js'

const { t } = useI18n()
const stream = useDaemonStream()

const props = defineProps({
  open: { type: Boolean, default: false },
  profile: { type: String, required: true },
  commit: { type: String, default: '' },
  localDir: { type: String, default: '' },
  initialPrefix: { type: String, default: '' },
})

const emit = defineEmits(['close'])
const dst = ref('')
const prefix = ref('')
const previewResult = ref(null)
const busy = ref(false)
const starting = ref(false)
const cancelling = ref(false)
const cancelled = ref(false)
const activeJobId = ref(null)
const trackedJob = ref(null)
const error = ref(null)
const { blockedReason } = useProfileActivity(() => props.profile)
let previewRequestSeq = 0
let previewAbort = null
let pollTimer = null
let startedAtMs = 0

function normalizePathCompare(p) {
  return String(p || '').trim().replaceAll('\\', '/').replace(/\/+$/, '').toLowerCase()
}

function validateDestinationClient(target) {
  const trimmed = String(target || '').trim()
  if (!trimmed) {
    return { message: t('files.restoreDstRequired'), hint: '', technical: '', isCancelled: false }
  }
  const normDst = normalizePathCompare(trimmed)
  const normLocal = normalizePathCompare(props.localDir)
  if (normLocal && (normDst === normLocal || normDst.startsWith(`${normLocal}/`) || normLocal.startsWith(`${normDst}/`))) {
    return { message: t('files.restoreDstOverlap'), hint: '', technical: '', isCancelled: false }
  }
  return null
}

function stopPolling() {
  if (pollTimer !== null) {
    window.clearInterval(pollTimer)
    pollTimer = null
  }
}

function invalidatePreview() {
  previewAbort?.abort()
  previewAbort = null
  stopPolling()
  previewRequestSeq++
  busy.value = false
  starting.value = false
  cancelling.value = false
  cancelled.value = false
  activeJobId.value = null
  trackedJob.value = null
  previewResult.value = null
  error.value = null
}

watch(
  () => props.open,
  (open) => {
    invalidatePreview()
    if (open) {
      prefix.value = props.initialPrefix || ''
    }
  }
)

watch([() => props.profile, () => props.commit, prefix, dst], () => {
  if (!activeJobId.value) invalidatePreview()
})

onUnmounted(() => {
  previewAbort?.abort()
  stopPolling()
})

const liveStreamJob = computed(() =>
  activeJobId.value ? (stream.jobs || []).find((j) => j.id === activeJobId.value) || null : null
)
const effectiveJob = computed(() => liveStreamJob.value || trackedJob.value)

const progressInfo = computed(() => {
  const job = effectiveJob.value
  const p = job?.progress || {}
  const filesDone = p.files_done ?? 0
  const filesTotal = p.files_total ?? 0
  const bytesDone = p.bytes ?? 0
  const bytesTotal = p.total_bytes ?? 0
  let percent = null
  if (bytesTotal > 0) {
    percent = Math.min(100, Math.floor((100 * bytesDone) / bytesTotal))
  } else if (filesTotal > 0) {
    percent = Math.min(100, Math.floor((100 * filesDone) / filesTotal))
  }
  let etaLabel = ''
  if (startedAtMs > 0 && percent !== null && percent >= 3 && percent < 100) {
    const elapsedSec = (Date.now() - startedAtMs) / 1000
    if (elapsedSec >= 1) {
      const remSec = Math.round((elapsedSec * (100 - percent)) / percent)
      if (Number.isFinite(remSec) && remSec > 0) {
        etaLabel = formatDuration(remSec)
      }
    }
  }
  return { filesDone, filesTotal, bytesDone, bytesTotal, percent, etaLabel }
})

function finalizeJob(job) {
  stopPolling()
  busy.value = false
  starting.value = false
  cancelling.value = false
  if (job.state === 'completed') {
    const res = job.result || job.summary || {}
    activeJobId.value = null
    trackedJob.value = null
    previewResult.value = res
    const msg = t('files.restoreCompleted', {
      files: res.file_count ?? res.files_restored ?? 0,
      bytes: formatBytes(res.total_bytes ?? res.bytes_restored ?? 0),
    })
    pushToast(msg, 'ok')
    emit('close')
    return
  }
  const resErr = job.result || job.summary || null
  const code = resErr?.code || ''
  if (code === 'cancelled' || resErr?.cancelled || job.state === 'cancelled') {
    activeJobId.value = null
    trackedJob.value = null
    cancelled.value = true
    return
  }
  activeJobId.value = null
  trackedJob.value = null
  error.value = translateApiError(resErr || t('errors.jobFailed'), t, 'errors.jobFailed')
}

watch(liveStreamJob, (job) => {
  if (job && job.state !== 'running') {
    finalizeJob(job)
  }
})

async function pollJobOnce(jobId) {
  try {
    const job = await fetchJob(jobId)
    if (activeJobId.value !== jobId) return
    trackedJob.value = job
    if (job && job.state !== 'running') {
      finalizeJob(job)
    }
  } catch {
  }
}

async function runRestore(dryRun) {
  if (busy.value || blockedReason.value) return
  const clientErr = validateDestinationClient(dst.value)
  if (clientErr) {
    error.value = clientErr
    return
  }
  previewAbort?.abort()
  stopPolling()
  const controller = new AbortController()
  previewAbort = controller
  const requestId = ++previewRequestSeq
  busy.value = true
  starting.value = true
  cancelled.value = false
  error.value = null
  try {
    const res = await restoreRemote(props.profile, {
      dst: dst.value.trim(),
      prefix: prefix.value.trim() || undefined,
      commit: props.commit || undefined,
      dryRun,
      async: !dryRun,
      signal: controller.signal,
    })
    if (controller.signal.aborted || requestId !== previewRequestSeq) return
    starting.value = false
    if (!dryRun && res?.id) {
      activeJobId.value = res.id
      trackedJob.value = res
      startedAtMs = Date.now()
      pollTimer = window.setInterval(() => pollJobOnce(res.id), 500)
      return
    }
    previewResult.value = res
    busy.value = false
    if (!dryRun) {
      const msg = t('files.restoreCompleted', {
        files: res?.file_count ?? res?.files_restored ?? 0,
        bytes: formatBytes(res?.total_bytes ?? res?.bytes_restored ?? 0),
      })
      pushToast(msg, 'ok')
      emit('close')
    }
  } catch (err) {
    if (!controller.signal.aborted && requestId === previewRequestSeq) {
      starting.value = false
      busy.value = false
      const translated = translateApiError(err, t, 'errors.jobFailed')
      if (translated.isCancelled) {
        cancelled.value = true
      } else {
        error.value = translated
      }
    }
  } finally {
    if (requestId === previewRequestSeq) {
      previewAbort = null
    }
  }
}

async function cancelActiveRestore() {
  if (!activeJobId.value || cancelling.value) return
  cancelling.value = true
  try {
    await cancelJob(activeJobId.value)
  } catch (err) {
    cancelling.value = false
    error.value = translateApiError(err, t, 'errors.generic')
  }
}

function onModalClose() {
  if (activeJobId.value && busy.value) {
    cancelActiveRestore()
    return
  }
  invalidatePreview()
  emit('close')
}
</script>

<template>
  <BaseModal :open="open" :title="t('files.restoreTitle')" @close="onModalClose">
    <div class="k-stack">
      <p class="k-muted k-text-sm k-restore-hint">{{ t('files.restoreHint') }}</p>
      <div v-if="commit" class="k-text-sm">{{ t('files.snapshot') }} · <span class="k-mono">{{ shortHash(commit, 10) }}</span></div>
      <ErrorBanner v-if="error" :error="error" fallback-key="errors.jobFailed" />
      <div v-if="cancelled" class="k-alert k-alert--info" role="status">{{ t('files.restoreCancelled') }}</div>
      <div v-if="blockedReason" class="k-alert k-alert--info" role="status">{{ blockedReason }}</div>

      <div class="k-field">
        <label for="restore-dst-input" class="k-field-label">{{ t('files.restoreDst') }}</label>
        <input
          id="restore-dst-input"
          v-model="dst"
          class="k-input k-mono"
          placeholder="/tmp/restored-files"
          :disabled="busy"
        />
      </div>

      <div class="k-field">
        <label for="restore-prefix-input" class="k-field-label">{{ t('files.restorePrefix') }}</label>
        <input id="restore-prefix-input" v-model="prefix" class="k-input k-mono" placeholder="/" :disabled="busy" />
      </div>

      <div v-if="activeJobId && busy" class="k-card k-card-body k-stack--sm" role="status">
        <div class="k-row k-row--between k-text-sm">
          <strong>{{ cancelling ? t('files.restoreCancelling') : t('files.restoreProgressLabel') }}</strong>
          <span v-if="progressInfo.percent !== null" class="k-mono">{{ progressInfo.percent }}%</span>
        </div>
        <progress
          class="k-progress"
          :aria-label="t('files.restoreProgressLabel')"
          :max="progressInfo.percent !== null ? 100 : undefined"
          :value="progressInfo.percent !== null ? progressInfo.percent : undefined"
        />
        <div class="k-row k-row--between k-row--wrap k-text-xs k-muted k-mono">
          <span>
            <template v-if="progressInfo.filesTotal > 0">
              {{ t('files.restoreFilesProgress', { done: progressInfo.filesDone, total: progressInfo.filesTotal }) }}
            </template>
            <template v-if="progressInfo.bytesTotal > 0">
              · {{ formatBytes(progressInfo.bytesDone) }} / {{ formatBytes(progressInfo.bytesTotal) }}
            </template>
          </span>
          <span v-if="progressInfo.etaLabel">{{ t('files.restoreEta', { eta: progressInfo.etaLabel }) }}</span>
        </div>
      </div>

      <div v-else-if="previewResult" class="k-alert k-alert--info k-mono">
        {{ previewResult.files_restored ?? previewResult.file_count ?? 0 }} {{ t('files.kind.file').toLowerCase() }}(s) ·
        {{ formatBytes(previewResult.bytes_restored ?? previewResult.total_bytes) }}
      </div>
    </div>

    <template #footer>
      <button
        v-if="activeJobId && busy"
        type="button"
        class="k-btn k-btn--danger"
        :disabled="cancelling"
        @click="cancelActiveRestore"
      >
        <UiIcon name="x" :size="16" />
        <span>{{ cancelling ? t('files.restoreCancelling') : t('common.cancel') }}</span>
      </button>
      <template v-else>
        <button type="button" class="k-btn" :disabled="starting" @click="onModalClose">
          {{ t('common.close') }}
        </button>
        <button type="button" class="k-btn" :disabled="busy || Boolean(blockedReason) || !dst.trim()" @click="runRestore(true)">
          <UiIcon name="eye" :size="16" />
          <span>{{ t('common.preview') }}</span>
        </button>
        <button
          type="button"
          class="k-btn k-btn--primary"
          :disabled="busy || Boolean(blockedReason) || !dst.trim()"
          @click="runRestore(false)"
        >
          <UiIcon name="rotate-ccw" :size="16" />
          <span>{{ starting ? t('files.restoreStarting') : t('files.restoreNow') }}</span>
        </button>
      </template>
    </template>
  </BaseModal>
</template>

<style scoped>
.k-restore-hint {
  margin: 0;
}
</style>
