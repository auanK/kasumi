<script setup>
import { computed } from 'vue'
import StatusBadge from '../../shared/ui/StatusBadge.vue'
import UiIcon from '../../shared/ui/UiIcon.vue'
import { useDaemonStream } from '../../entities/daemon/useDaemonStream.js'
import { t } from '../../shared/i18n/index.js'
import { extractDetailDuration, formatDuration, formatTimestamp, translateWithFallback } from '../../shared/lib/format.js'

defineEmits(['open-system', 'open-profile'])
const stream = useDaemonStream()
const live = computed(() => stream.daemonStatus || {})
const events = computed(() => stream.logs.slice(-5).reverse())
const stateLabel = computed(() => t(stream.streamState === 'connected' ? 'system.pillOnline' :
  stream.streamState === 'reconnecting' ? 'system.pillReconnecting' : 'system.pillOffline'))

function eventDuration(entry) {
  return extractDetailDuration(entry?.detail)
}

function eventLabel(entry) {
  const mappedKind = entry.kind === 'cancelled' ? 'sync_cancelled' : entry.kind
  if (mappedKind === 'skipped_local_path') {
    const label = t('event.skipped_local_path')
    return entry.detail ? `${label}: ${entry.detail}` : label
  }
  const key = 'event.' + (eventTone(entry) === 'unchanged' ? 'unchanged' : mappedKind)
  return translateWithFallback(t, key, entry.detail || mappedKind.replaceAll('_', ' '))
}

function eventTone(entry) {
  if (entry.kind === 'fast_noop' ||
      (entry.kind === 'sync_completed' && (entry.outcome === 'no_changes' ||
        /^up=0, down=0, rm=0, mv=0(?:\s|$)/.test(entry.detail || '')))) return 'unchanged'
  if (entry.kind === 'sync_completed') return 'success'
  if (['sync_error', 'needs_attention', 'failed', 'error'].includes(entry.kind)) return 'error'
  if (['paused', 'locked', 'backoff', 'sync_cancelled', 'cancelled', 'skipped_local_path', 'auth_failed'].includes(entry.kind)) return 'warning'
  if (['sync_started', 'started', 'resumed'].includes(entry.kind)) return 'running'
  return 'neutral'
}
</script>

<template>
  <aside class="k-service-panel" :aria-label="t('system.title')">
    <section>
      <div class="k-section-header">
        <h2 class="k-row k-row--sm"><UiIcon name="monitor" :size="16" class="k-muted" /><span>{{ t('overview.thisDevice') }}</span></h2>
        <button type="button" class="k-btn k-btn--compact" @click="$emit('open-system', 'daemon')">
          <UiIcon name="settings" :size="16" />
          <span>{{ t('overview.serviceSettings') }}</span>
        </button>
      </div>
      <div class="k-card k-service-card">
        <header class="k-card-header">
          <strong class="k-row k-row--sm"><UiIcon name="server" :size="16" class="k-muted" /><span>Kasumi</span></strong>
          <StatusBadge :state="stream.streamState" :label="stateLabel" />
        </header>
        <dl class="k-facts">
          <dt><UiIcon name="monitor" :size="15" class="k-fact-ico" /><span>{{ t('overview.device') }}</span></dt><dd>{{ live.machine_name || '—' }}</dd>
          <dt><UiIcon name="clock" :size="15" class="k-fact-ico" /><span>{{ t('overview.uptime') }}</span></dt><dd>{{ formatDuration(stream.liveUptimeSeconds ?? live.uptime_seconds) }}</dd>
          <dt><UiIcon name="power" :size="15" class="k-fact-ico" /><span>{{ t('overview.autostart') }}</span></dt>
          <dd>{{ live.autostart ? t(!live.autostart.supported ? 'overview.serviceUnavailable' : live.autostart.installed ? 'common.enabled' : 'common.disabled') : '—' }}</dd>
          <dt><UiIcon name="tag" :size="15" class="k-fact-ico" /><span>{{ t('overview.version') }}</span></dt><dd>{{ live.kasumi_version ? 'v' + live.kasumi_version : '—' }}</dd>
        </dl>
        <div v-if="stream.streamState === 'offline'" class="k-alert k-alert--warn k-row k-row--between k-row--wrap" role="status">
          <span class="k-text-xs">{{ t('system.daemonOfflineHint') }}</span>
          <button type="button" class="k-btn k-btn--compact" @click="stream.reconnectDaemonStream()">
            <UiIcon name="refresh-cw" :size="14" />
            <span>{{ t('system.reconnect') }}</span>
          </button>
        </div>
      </div>
    </section>
    <section>
      <div class="k-section-header">
        <h2 class="k-row k-row--sm"><UiIcon name="activity" :size="16" class="k-muted" /><span>{{ t('overview.activity') }}</span></h2>
        <button type="button" class="k-btn k-btn--compact" @click="$emit('open-system', 'logs')">
          <UiIcon name="scroll-text" :size="16" />
          <span>{{ t('overview.viewLogs') }}</span>
        </button>
      </div>
      <div class="k-card k-service-events">
        <p v-if="!events.length" class="k-muted k-event-empty">{{ t('overview.noActivity') }}</p>
        <ul v-else>
          <li v-for="entry in events" :key="entry.seq" :data-tone="eventTone(entry)">
            <div class="k-event-head">
              <button v-if="entry.profile_name" type="button" class="k-event-profile" @click="$emit('open-profile', entry.profile_name)">{{ entry.profile_name }}</button>
              <strong v-else>{{ t('overview.thisDevice') }}</strong>
              <time>{{ formatTimestamp(entry.timestamp_unix) }}</time>
            </div>
            <div class="k-event-foot">
              <span class="k-event-detail" :title="entry.detail">{{ eventLabel(entry) }}</span>
              <span v-if="eventDuration(entry)" class="k-event-dur">{{ eventDuration(entry) }}</span>
            </div>
          </li>
        </ul>
      </div>
    </section>
  </aside>
</template>
