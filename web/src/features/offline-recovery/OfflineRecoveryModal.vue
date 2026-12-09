<script setup>
import { computed, onUnmounted, ref, watch } from 'vue'
import BaseModal from '../../shared/ui/BaseModal.vue'
import ErrorBanner from '../../shared/ui/ErrorBanner.vue'
import PasswordField from '../../shared/ui/PasswordField.vue'
import UiBanner from '../../shared/ui/UiBanner.vue'
import UiButton from '../../shared/ui/UiButton.vue'
import UiField from '../../shared/ui/UiField.vue'
import { cancelJob, fetchJob } from '../../entities/job/maintenance.js'
import { startOfflineRecovery } from '../../entities/inspection/remote.js'
import { useDaemonStream } from '../../entities/daemon/useDaemonStream.js'
import { pushToast } from '../../shared/ui/useToasts.js'
import { useI18n } from '../../shared/i18n/index.js'
import { translateApiError } from '../../shared/lib/errors.js'
import { formatBytes, shortHash } from '../../shared/lib/format.js'

const { t } = useI18n()
const stream = useDaemonStream()

const props = defineProps({
  open: { type: Boolean, default: false },
})

const emit = defineEmits(['close'])

const source = ref('')
const dst = ref('')
const authMode = ref('password')
const password = ref('')
const saltPassword = ref('')
const masterKeyHex = ref('')
const dryRun = ref(false)

const starting = ref(false)
const finishing = ref(false)
const cancelling = ref(false)
const cancelled = ref(false)
const activeJobId = ref(null)
const trackedJob = ref(null)
const report = ref(null)
const error = ref(null)
let pollTimer = null
let sessionSeq = 0
let terminalHandledForId = null

function stopPolling() {
  if (pollTimer !== null) {
    window.clearInterval(pollTimer)
    pollTimer = null
  }
}

function clearSecrets() {
  password.value = ''
  saltPassword.value = ''
  masterKeyHex.value = ''
}

function resetJobState() {
  stopPolling()
  sessionSeq += 1
  terminalHandledForId = null
  starting.value = false
  finishing.value = false
  cancelling.value = false
  cancelled.value = false
  activeJobId.value = null
  trackedJob.value = null
  report.value = null
  error.value = null
}

watch(() => props.open, (open) => {
  resetJobState()
  if (!open) {
    clearSecrets()
  }
})

onUnmounted(() => {
  stopPolling()
  sessionSeq += 1
  clearSecrets()
})

const liveStreamJob = computed(() =>
  activeJobId.value ? (stream.jobs || []).find((j) => j.id === activeJobId.value) || null : null
)
const effectiveJob = computed(() => liveStreamJob.value || trackedJob.value)
const running = computed(() => Boolean(starting.value || activeJobId.value || finishing.value))
const progressText = computed(() => {
  const p = effectiveJob.value?.progress
  if (!p || typeof p !== 'object') return t('offlineRecovery.running')
  if (p.total_objects > 0) {
    return `${t('offlineRecovery.running')} (${p.objects ?? 0}/${p.total_objects})`
  }
  return t('offlineRecovery.running')
})

const recoveredTotalCount = computed(() => {
  if (!report.value) return 0
  return (
    (report.value.loose_files_recovered ?? 0) +
    (report.value.pack_members_recovered ?? 0) +
    (report.value.chunked_files_recovered ?? 0)
  )
})

async function handleJobTerminal(job) {
  if (!job || job.state === 'running') return
  const key = job.id ?? -1
  if (terminalHandledForId === key) return
  terminalHandledForId = key
  const seq = sessionSeq

  stopPolling()
  cancelling.value = false

  let resolvedJob = job
  if (!job.result && job.id != null && (job.state === 'completed' || job.state === 'failed')) {
    finishing.value = true
    try {
      const fetched = await fetchJob(job.id)
      if (seq !== sessionSeq) return
      if (fetched) {
        trackedJob.value = fetched
        resolvedJob = fetched
      }
    } catch {
      if (seq !== sessionSeq) return
    } finally {
      if (seq === sessionSeq) finishing.value = false
    }
  }
  if (seq !== sessionSeq) return

  activeJobId.value = null
  if (resolvedJob.state === 'completed') {
    const data = resolvedJob.result || resolvedJob.summary || {}
    report.value = data
    const count =
      (data.loose_files_recovered ?? 0) +
      (data.pack_members_recovered ?? 0) +
      (data.chunked_files_recovered ?? 0)
    pushToast(
      t(data.dry_run ? 'offlineRecovery.previewCompleted' : 'offlineRecovery.completed', {
        files: count,
        bytes: formatBytes(data.total_recovered_bytes ?? 0),
      }),
      'ok'
    )
  } else if (resolvedJob.state === 'cancelled') {
    cancelled.value = true
  } else {
    const failure = resolvedJob.result || resolvedJob.summary || {}
    const code = failure.code || 'recovery_failed'
    const raw = failure.error || t('errors.recoveryFailed')
    const fakeErr = { code, message: raw, detail: raw }
    error.value = translateApiError(fakeErr, t, 'errors.recoveryFailed')
  }
}

watch(effectiveJob, handleJobTerminal)

async function pollJob(jobId) {
  try {
    const job = await fetchJob(jobId)
    trackedJob.value = job
    handleJobTerminal(job)
  } catch {
    // Keep polling until job finishes or modal closes
  }
}

async function submit() {
  if (running.value) return
  resetJobState()

  const trimmedSource = source.value.trim()
  const trimmedDst = dst.value.trim()
  if (!trimmedSource) {
    error.value = { message: t('offlineRecovery.sourceRequired'), hint: '', technical: '' }
    return
  }
  if (!trimmedDst) {
    error.value = { message: t('offlineRecovery.dstRequired'), hint: '', technical: '' }
    return
  }
  const usingKey = authMode.value === 'masterKey'
  const keyVal = masterKeyHex.value.trim()
  const pwVal = password.value
  const saltVal = saltPassword.value
  if (usingKey ? !keyVal : (!pwVal || !saltVal)) {
    error.value = { message: t('offlineRecovery.credentialsRequired'), hint: '', technical: '' }
    return
  }

  starting.value = true
  try {
    const response = await startOfflineRecovery({
      source: trimmedSource,
      dst: trimmedDst,
      masterKeyHex: usingKey ? keyVal : '',
      password: usingKey ? '' : pwVal,
      saltPassword: usingKey ? '' : saltVal,
      dryRun: dryRun.value,
      async: true,
    })
    clearSecrets()
    if (response?.id && response?.state === 'running') {
      activeJobId.value = response.id
      trackedJob.value = response
      pollTimer = window.setInterval(() => {
        if (activeJobId.value) pollJob(activeJobId.value)
      }, 1000)
      await pollJob(response.id)
    } else if (response?.id) {
      trackedJob.value = response
      handleJobTerminal(response)
    } else if (response) {
      report.value = response
    }
  } catch (err) {
    error.value = translateApiError(err, t, 'errors.recoveryFailed')
  } finally {
    starting.value = false
  }
}

async function handleCancel() {
  if (!activeJobId.value || cancelling.value) return
  cancelling.value = true
  try {
    await cancelJob(activeJobId.value)
  } catch {
    cancelling.value = false
  }
}

function handleClose() {
  clearSecrets()
  emit('close')
}
</script>

<template>
  <BaseModal :open="open" :title="t('offlineRecovery.title')" @close="handleClose">
    <form class="k-stack" @submit.prevent="submit">
      <p class="k-muted k-text-sm">{{ t('offlineRecovery.intro') }}</p>

      <ErrorBanner v-if="error" :error="error" fallback-key="errors.recoveryFailed" compact />
      <UiBanner v-if="cancelled" tone="info" :message="t('offlineRecovery.cancelled')" />

      <UiField
        :label="t('offlineRecovery.sourceLabel')"
        for-id="offline-recovery-source"
        :hint="t('offlineRecovery.sourceHint')"
        required
      >
        <input
          id="offline-recovery-source"
          v-model="source"
          type="text"
          class="k-input"
          :placeholder="t('offlineRecovery.sourcePlaceholder')"
          :disabled="running"
          required
        >
      </UiField>

      <UiField
        :label="t('offlineRecovery.dstLabel')"
        for-id="offline-recovery-dst"
        :hint="t('offlineRecovery.dstHint')"
        required
      >
        <input
          id="offline-recovery-dst"
          v-model="dst"
          type="text"
          class="k-input"
          :placeholder="t('offlineRecovery.dstPlaceholder')"
          :disabled="running"
          required
        >
      </UiField>

      <div class="k-field">
        <span class="k-field-label">{{ t('offlineRecovery.authModeLabel') }}</span>
        <div class="k-row k-row--sm">
          <UiButton
            size="sm"
            :variant="authMode === 'password' ? 'primary' : 'ghost'"
            :disabled="running"
            @click="authMode = 'password'"
          >
            {{ t('offlineRecovery.modePassword') }}
          </UiButton>
          <UiButton
            size="sm"
            :variant="authMode === 'masterKey' ? 'primary' : 'ghost'"
            :disabled="running"
            @click="authMode = 'masterKey'"
          >
            {{ t('offlineRecovery.modeMasterKey') }}
          </UiButton>
        </div>
      </div>

      <template v-if="authMode === 'password'">
        <PasswordField
          v-model="password"
          :label="t('wizard.vaultPasswordSimple')"
          autocomplete="off"
          :disabled="running"
          required
        />
        <PasswordField
          v-model="saltPassword"
          :label="t('wizard.saltPasswordSimple')"
          autocomplete="off"
          :disabled="running"
          required
        />
      </template>

      <PasswordField
        v-else
        v-model="masterKeyHex"
        :label="t('offlineRecovery.masterKeyLabel')"
        :placeholder="t('offlineRecovery.masterKeyPlaceholder')"
        autocomplete="off"
        :disabled="running"
        required
      />

      <label class="k-checkbox k-row k-row--sm">
        <input v-model="dryRun" type="checkbox" :disabled="running">
        <span>{{ t('offlineRecovery.dryRunLabel') }}</span>
      </label>

      <div v-if="running" class="k-banner k-banner--info k-row k-row--between" role="status">
        <span>{{ cancelling ? t('offlineRecovery.cancelling') : progressText }}</span>
        <UiButton v-if="activeJobId" size="sm" variant="ghost" :disabled="cancelling" @click="handleCancel">
          {{ t('common.cancel') }}
        </UiButton>
      </div>

      <div v-if="report" class="k-card k-stack">
        <strong>
          {{
            t(report.dry_run ? 'offlineRecovery.previewCompleted' : 'offlineRecovery.completed', {
              files: recoveredTotalCount,
              bytes: formatBytes(report.total_recovered_bytes ?? 0),
            })
          }}
        </strong>
        <dl class="k-metrics-grid">
          <div><dt>{{ t('maintenance.objectsScanned') }}</dt><dd>{{ report.objects_scanned ?? 0 }}</dd></div>
          <div><dt>{{ t('maintenance.looseFilesRecovered') }}</dt><dd>{{ report.loose_files_recovered ?? 0 }}</dd></div>
          <div><dt>{{ t('maintenance.packMembersRecovered') }}</dt><dd>{{ report.pack_members_recovered ?? 0 }}</dd></div>
          <div><dt>{{ t('maintenance.chunkedFilesRecovered') }}</dt><dd>{{ report.chunked_files_recovered ?? 0 }}</dd></div>
        </dl>
        <p v-if="report.duplicate_contents_deduplicated" class="k-muted k-text-sm">
          {{ t('offlineRecovery.deduplicated', { count: report.duplicate_contents_deduplicated }) }}
        </p>
        <p v-if="recoveredTotalCount === 0 && !(report.issues?.length)" class="k-muted k-text-sm">
          {{ t('offlineRecovery.emptyResult') }}
        </p>
        <div v-if="report.issues?.length" class="k-stack" role="alert">
          <strong>{{ t('offlineRecovery.issuesTitle', { count: report.issues.length }) }}</strong>
          <ul class="k-recovery-list">
            <li v-for="issue in report.issues" :key="issue.object_identifier + ':' + issue.kind">
              <code>{{ shortHash(issue.object_identifier) }}</code> — {{ issue.detail }}
            </li>
          </ul>
        </div>
        <details v-if="report.recovered_files?.length">
          <summary>{{ t('offlineRecovery.recoveredFilesTitle', { count: report.recovered_files.length }) }}</summary>
          <ul class="k-recovery-list">
            <li v-for="file in report.recovered_files.slice(0, 200)" :key="file.object_identifier + ':' + file.output_relative_path">
              <code>{{ file.output_relative_path }}</code> ({{ formatBytes(file.size ?? 0) }})
            </li>
          </ul>
        </details>
      </div>

      <footer class="k-modal-actions k-row k-row--end k-row--sm">
        <UiButton variant="ghost" @click="handleClose">{{ t('common.close') }}</UiButton>
        <UiButton type="submit" variant="primary" icon="life-buoy" :loading="running" :disabled="running">
          {{ t(dryRun ? 'offlineRecovery.simulateButton' : 'offlineRecovery.startButton') }}
        </UiButton>
      </footer>
    </form>
  </BaseModal>
</template>

<style scoped>
.k-recovery-list {
  margin: 0;
  padding-inline-start: 1.25rem;
  max-block-size: 12rem;
  overflow: auto;
  font-size: var(--k-font-xs);
}
</style>
