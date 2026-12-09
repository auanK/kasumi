<script setup>
import { computed, ref, useId } from 'vue'
import ErrorBanner from '../../shared/ui/ErrorBanner.vue'
import UiBanner from '../../shared/ui/UiBanner.vue'
import UiIcon from '../../shared/ui/UiIcon.vue'
import { useI18n } from '../../shared/i18n/index.js'
import { formatTimestamp, formatDuration, formatDurationMs, shortHash, translateWithFallback } from '../../shared/lib/format.js'
import { resolveJobDurationMs } from '../../entities/job/lib/jobFormat.js'

const { t } = useI18n()

const props = defineProps({
  profile: { type: Object, required: true },
  daemonState: { type: Object, default: null },
  compact: Boolean,
})
const technicalOpen = ref(false)
const technicalId = useId()
const live = computed(() => props.daemonState || props.profile.daemon || {})
const activity = computed(() => props.profile.activity || {})
const lastSync = computed(() => activity.value.last_complete_sync)
const latest = computed(() => activity.value.last_attempt)
const commit = computed(() => activity.value.accepted_commit)
const executions = computed(() =>
  [...(activity.value.recent_executions || [])]
    .sort((a, b) => (b.finished_at || b.started_at || 0) - (a.finished_at || a.started_at || 0))
    .slice(0, 30)
)
const lastSyncDurationMs = computed(() =>
  resolveJobDurationMs(
    lastSync.value,
    live.value.last_sync_finished_at,
    live.value.last_sync_started_at
  )
)
const lastSyncNote = computed(() => {
  const parts = []
  if (lastSync.value?.status) parts.push(outcome(lastSync.value.status))
  if (lastSyncDurationMs.value != null) parts.push(formatDurationMs(lastSyncDurationMs.value))
  return parts.join(' · ')
})
const watchEnabled = computed(() => live.value.watch_enabled ?? props.profile.watch_enabled ?? true)
const interval = computed(() => live.value.sync_interval_seconds ?? props.profile.sync_interval_seconds ?? 300)
const cancelledNotice = computed(() =>
  live.value.last_outcome === 'cancelled' && !live.value.last_error
    ? t('overview.cancelledNotice')
    : ''
)
const issue = computed(() => {
  if (live.value.last_error) return live.value.last_error
  if (props.profile.state === 'problem') {
    return {
      message: t('overview.localProblem', { problem: props.profile.problem || '—' }),
      hint: '',
      technical: '',
      isCancelled: false,
    }
  }
  return ''
})
function operation(value) {
  return value ? translateWithFallback(t, 'operation.' + value, value) : '—'
}
function outcome(value) {
  return value ? translateWithFallback(t, 'outcome.' + value, value) : '—'
}
</script>

<template>
  <div class="k-overview" :class="{ 'k-overview--compact': compact }">
    <ErrorBanner v-if="issue" :error="issue" fallback-key="errors.syncFailed" />
    <UiBanner v-else-if="cancelledNotice" tone="info" icon="info">{{ cancelledNotice }}</UiBanner>
    <div class="k-overview-grid">
      <section>
        <h3 class="k-row k-row--sm"><UiIcon name="folder-open" :size="16" class="k-muted" /><span>{{ t('overview.folders') }}</span></h3>
        <dl class="k-facts">
          <dt><UiIcon name="folder" :size="15" class="k-fact-ico" /><span>{{ t('wizard.localDir') }}</span></dt>
          <dd class="k-path" :class="{ 'k-truncate': compact }" :title="compact ? profile.local_dir : undefined">{{ profile.local_dir || '—' }}</dd>
          <dt><UiIcon name="cloud" :size="15" class="k-fact-ico" /><span>{{ t('wizard.remoteDir') }}</span></dt>
          <dd class="k-path" :class="{ 'k-truncate': compact }" :title="compact ? profile.remote_dir : undefined">{{ profile.remote_dir || '—' }}</dd>
          <dt><UiIcon name="eye" :size="15" class="k-fact-ico" /><span>{{ t('overview.watch') }}</span></dt>
          <dd>{{ watchEnabled ? t('common.enabled') : t('common.disabled') }}</dd>
          <dt><UiIcon name="timer" :size="15" class="k-fact-ico" /><span>{{ t('overview.interval') }}</span></dt>
          <dd>{{ interval ? formatDuration(interval) : t('common.disabled') }}</dd>
        </dl>
      </section>
      <section>
        <h3 class="k-row k-row--sm"><UiIcon name="activity" :size="16" class="k-muted" /><span>{{ t('overview.profileActivity') }}</span></h3>
        <dl class="k-facts">
          <slot name="current-activity" />
          <dt class="k-overview-last-sync"><UiIcon name="clock" :size="15" class="k-fact-ico" /><span>{{ t('profile.lastSync') }}</span></dt>
          <dd class="k-overview-last-sync">
            {{ lastSync?.finished_at || live.last_sync_finished_at ? formatTimestamp(lastSync?.finished_at || live.last_sync_finished_at) : t('profile.neverSynced') }}
            <span v-if="lastSyncNote" class="k-fact-note">{{ lastSyncNote }}</span>
          </dd>
          <dt><UiIcon name="git-commit-horizontal" :size="15" class="k-fact-ico" /><span>{{ t('overview.lastChange') }}</span></dt>
          <dd>
            {{ commit ? formatTimestamp(commit.created_at) : '—' }}
            <small v-if="commit?.machine_name" class="k-fact-note" :class="{ 'k-fact-note--inline': compact }">
              <span v-if="compact" aria-hidden="true">· </span>{{ commit.machine_name }}
            </small>
          </dd>
          <dt><UiIcon name="refresh-cw" :size="15" class="k-fact-ico" /><span>{{ t('overview.nextCheck') }}</span></dt>
          <dd>{{ formatTimestamp(live.next_sync_at) }}</dd>
          <dt><UiIcon name="file-diff" :size="15" class="k-fact-ico" /><span>{{ t('overview.pending') }}</span></dt>
          <dd>{{ live.dirty_paths_count ?? '—' }}</dd>
        </dl>
      </section>
    </div>
    <footer v-if="compact" class="k-profile-actions">
      <slot name="actions" />
      <button type="button" class="k-profile-technical-toggle" :aria-expanded="technicalOpen"
        :aria-controls="technicalId" @click="technicalOpen = !technicalOpen">
        <span>{{ t('overview.technicalDetails') }}</span>
        <UiIcon :name="technicalOpen ? 'chevron-up' : 'chevron-down'" :size="16" />
      </button>
    </footer>
    <component :is="compact ? 'div' : 'details'" v-show="!compact || technicalOpen"
      :id="compact ? technicalId : undefined" class="k-disclosure" :class="{ 'k-show-advanced': !compact }">
      <summary v-if="!compact">
        <UiIcon name="info" :size="15" class="k-muted" />
        <span>{{ t('overview.technicalDetails') }}</span>
      </summary>
      <div class="k-disclosure-body k-stack">
        <dl class="k-facts">
          <dt><UiIcon name="hard-drive" :size="15" class="k-fact-ico" /><span>{{ t('overview.localState') }}</span></dt>
          <dd>{{ profile.state || '—' }}</dd>
          <dt><UiIcon name="shield-check" :size="15" class="k-fact-ico" /><span>{{ t('settings.securityTitle') }}</span></dt>
          <dd>{{ profile.key_storage || '—' }}</dd>
          <dt><UiIcon name="git-commit-horizontal" :size="15" class="k-fact-ico" /><span>{{ t('overview.acceptedCommit') }}</span></dt>
          <dd class="k-path">{{ commit?.commit_id || '—' }}</dd>
          <dt><UiIcon name="cpu" :size="15" class="k-fact-ico" /><span>{{ t('overview.machineId') }}</span></dt>
          <dd class="k-path">{{ commit?.machine_id_hex || '—' }}</dd>
          <dt><UiIcon name="history" :size="15" class="k-fact-ico" /><span>{{ t('overview.retention') }}</span></dt>
          <dd>{{ t('overview.retentionValue', { depth: profile.min_history_depth ?? '—', hours: profile.min_history_age_hours ?? '—' }) }}</dd>
          <dt><UiIcon name="activity" :size="15" class="k-fact-ico" /><span>{{ t('overview.lastAttempt') }}</span></dt>
          <dd>
            <template v-if="latest">
              {{ operation(latest.operation) + ' · ' + outcome(latest.status) }}<template v-if="latest.duration_ms != null"> · {{ formatDurationMs(latest.duration_ms) }}</template>
            </template>
            <template v-else>—</template>
          </dd>
        </dl>
        <div v-if="executions.length" class="k-table-scroll k-overview-history" role="region"
          :aria-label="t('overview.recentExecutions')" tabindex="0">
          <table class="k-data-table">
            <caption>{{ t('overview.recentExecutions') }}</caption>
            <thead><tr><th>{{ t('overview.lastAttempt') }}</th><th>{{ t('overview.when') }}</th><th>{{ t('overview.duration') }}</th><th>{{ t('overview.result') }}</th><th>{{ t('overview.acceptedCommit') }}</th></tr></thead>
            <tbody><tr v-for="entry in executions" :key="entry.execution_id">
              <td>{{ operation(entry.operation) }}</td>
              <td>{{ formatTimestamp(entry.finished_at || entry.started_at) }}</td>
              <td class="k-mono">{{ formatDurationMs(entry.duration_ms) }}</td>
              <td :title="entry.detail">{{ outcome(entry.status) }}<span v-if="entry.detail" class="k-fact-note k-truncate">{{ entry.detail }}</span></td>
              <td class="k-mono" :title="entry.commit_id">{{ shortHash(entry.commit_id) }}</td>
            </tr></tbody>
          </table>
        </div>
      </div>
    </component>
  </div>
</template>
