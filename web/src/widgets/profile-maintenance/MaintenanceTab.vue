<script setup>
import { computed, onUnmounted, ref, watch } from 'vue'
import { fetchJob } from '../../entities/job/maintenance.js'
import { useDaemonStream } from '../../entities/daemon/useDaemonStream.js'
import { useProfileActivity } from '../../entities/profile/useProfileActivity.js'
import { pushToast } from '../../shared/ui/useToasts.js'
import { useI18n } from '../../shared/i18n/index.js'
import { SIMULATION_OPS, formatJobHeadline, isDryRunJob } from '../../entities/job/lib/jobFormat.js'
import IgnoreRulesCard from './IgnoreRulesCard.vue'
import JobsActivityCard from './JobsActivityCard.vue'
import QuickActionsCard from './QuickActionsCard.vue'
import RemoteRecoveryCard from './RemoteRecoveryCard.vue'
import VaultSpaceCard from './VaultSpaceCard.vue'

const { t } = useI18n()

const props = defineProps({
  profile: { type: String, required: true },
  profileData: { type: Object, default: null },
})

const stream = useDaemonStream()
const { blockedReason } = useProfileActivity(() => props.profile)
const submittedJobs = ref([])
const startingAction = ref(false)
const removingUnknown = ref(false)
const verifyingJobs = new Set()
const notifiedFinished = new Set()
let pollAbort

function normalizeExecState(status) {
  if (!status) return 'completed'
  if (status === 'in_progress') return 'running'
  if (status === 'failed' || status === 'blocked' || status === 'uncertain') return 'failed'
  return 'completed'
}

function normalizeOpKey(op) {
  return op === 'garbage_collect' ? 'gc' : String(op || '')
}

function execToJobRow(exec) {
  const op = normalizeOpKey(exec.operation)
  const state = normalizeExecState(exec.status)
  const summary = {
    detail: exec.detail || '',
    commit_id: exec.commit_id || '',
    outcome: exec.status || '',
  }
  if (op === 'gc') {
    summary.removed_objects = exec.summary_a ?? 0
    summary.removed_bytes = exec.summary_bytes ?? 0
  } else if (op === 'fsck') {
    summary.checked_objects = exec.summary_a ?? 0
    summary.checked_plaintext_bytes = exec.summary_bytes ?? 0
  } else if (op === 'repack') {
    summary.repacked_blobs = exec.summary_a ?? 0
    summary.new_packs = exec.summary_b ?? 0
    summary.repacked_plaintext_bytes = exec.summary_bytes ?? 0
  } else if (op === 'sync') {
    summary.uploaded = exec.summary_a ?? 0
    summary.downloaded = exec.summary_b ?? 0
  }
  if (state === 'failed' && exec.detail) {
    summary.error = exec.detail
  }
  return {
    id: `exec:${exec.execution_id}`,
    execution_id: exec.execution_id,
    persisted: true,
    profile: props.profile,
    operation: op,
    state,
    outcome: exec.status,
    started_at: exec.started_at || 0,
    finished_at: exec.finished_at || 0,
    duration_ms: exec.duration_ms ?? null,
    summary,
    result: summary,
  }
}

const profileJobs = computed(() => {
  const byId = new Map()
  for (const job of submittedJobs.value) {
    if (job?.id && (!job.profile || job.profile === props.profile)) byId.set(String(job.id), job)
  }
  for (const job of stream.jobs || []) {
    if (job?.id && (!job.profile || job.profile === props.profile)) {
      const key = String(job.id)
      byId.set(key, { ...(byId.get(key) || {}), ...job })
    }
  }
  const existing = Array.from(byId.values())
  const recent = props.profileData?.activity?.recent_executions || []
  for (const exec of recent) {
    if (!exec?.execution_id) continue
    const op = normalizeOpKey(exec.operation)
    const duplicate = existing.some((job) => {
      if (job.execution_id && job.execution_id === exec.execution_id) return true
      if (normalizeOpKey(job.operation) !== op) return false
      const dt = Math.abs((job.started_at || 0) - (exec.started_at || 0))
      return dt <= 5
    })
    if (!duplicate) {
      const row = execToJobRow(exec)
      byId.set(row.id, row)
    }
  }
  return Array.from(byId.values()).sort(
    (a, b) => (b.finished_at || b.started_at || 0) - (a.finished_at || a.started_at || 0) || Number(b.id || 0) - Number(a.id || 0)
  )
})

const runningJob = computed(() => profileJobs.value.some((job) => job.state === 'running'))
const actionReason = computed(() => blockedReason.value ||
  (runningJob.value ? t('workspace.jobInProgress') : ''))

function markJobInterrupted(id) {
  submittedJobs.value = submittedJobs.value.map((job) =>
    job.id === id && job.state === 'running'
      ? { ...job, state: 'failed', result: { error: t('maintenance.jobInterrupted') } }
      : job
  )
}

async function reconcileSubmittedJobs() {
  const liveIds = new Set((stream.jobs || []).map((job) => job.id))
  const currentInstance = stream.daemonInstance || ''
  for (const job of submittedJobs.value) {
    if (!job?.id || job.state !== 'running') continue
    if (liveIds.has(job.id)) continue
    if (currentInstance && job.daemonInstance && currentInstance !== job.daemonInstance) {
      markJobInterrupted(job.id)
      continue
    }
    if (verifyingJobs.has(job.id)) continue
    verifyingJobs.add(job.id)
    pollAbort ??= new AbortController()
    try {
      const updated = await fetchJob(job.id, pollAbort.signal)
      if (updated?.id) {
        submittedJobs.value = submittedJobs.value.map((entry) =>
          entry.id === updated.id ? { ...entry, ...updated } : entry
        )
      }
    } catch (err) {
      if (err?.status === 404) {
        markJobInterrupted(job.id)
      }
    } finally {
      verifyingJobs.delete(job.id)
    }
  }
}

watch(
  profileJobs,
  (current, before) => {
    const previouslyRunning = new Set((before || []).filter((j) => j.state === 'running').map((j) => j.id))
    for (const job of current) {
      if (!job?.id || job.operation === 'preview' || job.state === 'running') continue
      if (!previouslyRunning.has(job.id) || notifiedFinished.has(job.id)) continue
      notifiedFinished.add(job.id)
      const headline = formatJobHeadline(job, t)
      const opLabel = t('operation.' + job.operation)
      if (job.state === 'failed') {
        pushToast(`${opLabel}: ${headline || t('maintenance.jobFailed')}`, 'error')
      } else if (SIMULATION_OPS.has(job.operation)) {
        const key = isDryRunJob(job) ? 'maintenance.simulationFinished' : 'maintenance.executionFinished'
        pushToast(`${t(key, { operation: opLabel })}${headline ? ' — ' + headline : ''}`, 'ok')
      } else {
        pushToast(`${opLabel}: ${headline || t('outcome.completed')}`, 'ok')
      }
    }
  },
  { flush: 'post' }
)

watch(
  [() => stream.jobs, () => stream.daemonInstance, () => stream.streamState],
  () => {
    reconcileSubmittedJobs()
  },
  { flush: 'post' }
)

onUnmounted(() => pollAbort?.abort())

function onJobCreated(job) {
  if (job?.id) {
    const tracked = { ...job, daemonInstance: stream.daemonInstance || '' }
    submittedJobs.value = [...submittedJobs.value.filter((j) => j.id !== job.id), tracked]
  }
}
</script>

<template>
  <div class="k-workspace-scroll">
    <div class="k-settings-layout">
      <div class="k-stack">
        <div v-if="actionReason" class="k-alert k-alert--info" role="status">{{ actionReason }}</div>
        <QuickActionsCard :profile="profile" :blocked-reason="actionReason || (removingUnknown ? t('common.loading') : '')"
          @working="startingAction = $event" @job-created="onJobCreated" />
        <RemoteRecoveryCard :key="profile" :profile="profile" :disabled="Boolean(actionReason) || startingAction"
          @working="removingUnknown = $event" @job-created="onJobCreated" />
        <IgnoreRulesCard :profile="profile" :disabled="Boolean(actionReason) || startingAction || removingUnknown" />
      </div>
      <aside class="k-stack">
        <VaultSpaceCard :profile="profile" />
        <JobsActivityCard :jobs="profileJobs" />
      </aside>
    </div>
  </div>
</template>
