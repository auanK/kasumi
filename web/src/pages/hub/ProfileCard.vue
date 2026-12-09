<script setup>
import { computed, ref } from 'vue'
import StatusBadge from '../../shared/ui/StatusBadge.vue'
import UiIcon from '../../shared/ui/UiIcon.vue'
import VaultIcon from '../../entities/profile/ui/VaultIcon.vue'
import ProfileOverview from '../../widgets/profile-overview/ProfileOverview.vue'
import { cancelProfileSync, pauseProfile, resumeProfile, triggerSync } from '../../entities/daemon/daemon.js'
import { pushToast } from '../../shared/ui/useToasts.js'
import { useProfileActivity } from '../../entities/profile/useProfileActivity.js'
import { formatDurationMs, formatTimestamp, translateWithFallback } from '../../shared/lib/format.js'
import { extractJobProgressMeter, formatJobStage, formatSyncActivity, isDryRunJob, resolveJobDurationMs } from '../../entities/job/lib/jobFormat.js'
import { useI18n } from '../../shared/i18n/index.js'
import { translateApiError } from '../../shared/lib/errors.js'

const { t } = useI18n()

const props = defineProps({
  profile: { type: Object, required: true },
  daemonState: { type: Object, default: null },
  expanded: Boolean,
})
const emit = defineEmits(['toggle', 'edit', 'browse', 'preview', 'unlock', 'refresh'])
const busy = ref(false)
const live = computed(() => props.daemonState || props.profile.daemon || {})
const isPaused = computed(() => Boolean(live.value.paused ?? props.profile.paused))
const isLocked = computed(() => live.value.locked || live.value.state === 'locked')
const { runningJob, activeJob, blockedReason } = useProfileActivity(() => props.profile.name)
const isRunning = computed(() => ['running_sync', 'syncing'].includes(live.value.state || props.profile.state))
const currentActivity = computed(() => {
  if (isRunning.value) return formatSyncActivity(live.value, t)
  const job = activeJob.value
  if (!job) return null
  const { current, total, countLabel, bytesLabel } = extractJobProgressMeter(job, t)
  const stage = formatJobStage(job, t)
  const dryRun = isDryRunJob(job)
  const label = translateWithFallback(t, 'operation.' + job.operation, t('outcome.running'))
  const count = job.operation === 'gc' && job.progress?.stage !== 'applying' ? '' : countLabel
  return {
    label,
    summary: count && total > 0 ? `${current}/${total}` : '',
    percent: null,
    details: [dryRun ? t('maintenance.simulationBadge') : '', stage, count, bytesLabel].filter(Boolean).join(' · '),
    path: job.progress?.item_path,
  }
})
const state = computed(() => {
  if (isRunning.value) return 'running_sync'
  if (runningJob.value) return 'running'
  if (live.value.busy) return live.value.active_operation === 'external' ? 'external' : 'running'
  if (isLocked.value) return 'locked'
  if (isPaused.value) return 'paused'
  if ((!live.value.state || live.value.state === 'idle') && ['initialized', 'problem'].includes(props.profile.state)) {
    return props.profile.state
  }
  return live.value.state || props.profile.state || 'unknown'
})
const previewBlocked = computed(() => isRunning.value ? t('workspace.syncInProgress') : blockedReason.value)
const lastSync = computed(() => props.profile.activity?.last_complete_sync?.finished_at || live.value.last_sync_finished_at)
const lastSyncDuration = computed(() =>
  resolveJobDurationMs(
    props.profile.activity?.last_complete_sync,
    live.value.last_sync_finished_at,
    live.value.last_sync_started_at
  )
)
const rowId = computed(() => 'profile-' + props.profile.name)

const syncDisabledReason = computed(() => {
  if (isLocked.value || isRunning.value) return ''
  if (isPaused.value) return t('profile.pausedSyncHint')
  return blockedReason.value || ''
})

async function runAction(action, label) {
  busy.value = true
  try {
    const response = await action()
    if (response?.failures?.length) {
      pushToast(translateApiError(response.failures[0].detail || response.failures[0], t, 'overview.actionFailed').message, 'error')
    } else {
      pushToast(props.profile.name + ' · ' + label, 'ok')
    }
    emit('refresh')
  } catch (error) {
    pushToast(translateApiError(error, t, 'overview.actionFailed').message, 'error')
  } finally {
    busy.value = false
  }
}

function sync() {
  if (isLocked.value) emit('unlock', props.profile)
  else if (isRunning.value) runAction(() => cancelProfileSync(props.profile.name), t('overview.syncCancelled'))
  else if (!blockedReason.value && !isPaused.value) runAction(() => triggerSync({ profile: props.profile.name }), t('overview.syncQueued'))
}
</script>

<template>
  <article class="k-profile-row" :class="{ 'is-open': expanded, 'is-syncing': isRunning || Boolean(activeJob) }">
    <button :id="'summary-' + profile.name" type="button" class="k-profile-summary" :aria-expanded="expanded"
      :style="currentActivity?.percent != null ? { '--k-profile-progress': currentActivity.percent + '%' } : undefined"
      :aria-controls="expanded ? rowId : undefined" @click="emit('toggle', profile.name)">
      <span class="k-profile-ident">
        <VaultIcon :profile="profile.name" :icon="profile.icon" size="sm" />
        <span class="k-truncate">{{ profile.name }}</span>
      </span>
      <span class="k-profile-last">
        {{ lastSync ? formatTimestamp(lastSync) : t('profile.neverSynced') }}
        <span v-if="lastSync && lastSyncDuration != null" class="k-faint"> · {{ formatDurationMs(lastSyncDuration) }}</span>
      </span>
      <span class="k-profile-state" :title="currentActivity?.label">
        <StatusBadge :state="state" :label="currentActivity?.label" />
        <span v-if="currentActivity?.summary" class="k-profile-count">· {{ currentActivity.summary }}</span>
      </span>
      <UiIcon name="chevron-down" :size="16" class="k-chevron-ico" />
    </button>
    <div v-if="expanded" :id="rowId" class="k-profile-body">
      <ProfileOverview :profile="profile" :daemon-state="daemonState" compact>
        <template v-if="currentActivity?.details || currentActivity?.path" #current-activity>
          <dt>
            <UiIcon name="activity" :size="15" class="k-fact-ico" />
            <span>{{ t('overview.currentActivity') }}</span>
          </dt>
          <dd class="k-profile-activity-detail">
            {{ currentActivity.details }}
            <span v-if="currentActivity.path" class="k-fact-note k-truncate" :title="currentActivity.path">
              {{ currentActivity.path }}
            </span>
          </dd>
        </template>
        <template #actions>
          <span class="k-btn-wrap" :title="syncDisabledReason || undefined">
            <button type="button" class="k-btn k-btn--primary"
              :disabled="busy || (!isLocked && !isRunning && (isPaused || Boolean(blockedReason)))"
              @click="sync">
              <UiIcon :name="isLocked ? 'lock-keyhole' : isRunning ? 'x' : 'refresh-cw'" :size="16" />
              <span>{{ isLocked ? t('profile.unlock') : isRunning ? t('profile.cancelSync') : t('profile.syncNow') }}</span>
            </button>
          </span>
          <button type="button" class="k-btn" :disabled="busy"
            @click="runAction(() => isPaused ? resumeProfile(profile.name) : pauseProfile(profile.name), t(isPaused ? 'overview.resumed' : 'overview.paused'))">
            <UiIcon :name="isPaused ? 'play' : 'pause'" :size="16" />
            <span>{{ t(isPaused ? 'profile.resume' : 'profile.pause') }}</span>
          </button>
          <button type="button" class="k-btn" :disabled="Boolean(previewBlocked)" :title="previewBlocked || undefined"
            @click="emit('preview', profile)">
            <UiIcon name="eye" :size="16" />
            <span>{{ t('overview.preview') }}</span>
          </button>
          <button type="button" class="k-btn" @click="emit('edit', profile)">
            <UiIcon name="settings" :size="16" />
            <span>{{ t('overview.edit') }}</span>
          </button>
          <button type="button" class="k-btn k-btn--ghost" @click="emit('browse', profile)">
            <UiIcon name="folder-open" :size="16" />
            <span>{{ t('overview.browse') }}</span>
            <UiIcon name="external-link" :size="16" />
          </button>
        </template>
      </ProfileOverview>
    </div>
  </article>
</template>
