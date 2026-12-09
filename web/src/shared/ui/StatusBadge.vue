<script setup>
import { computed } from 'vue'
import UiIcon from './UiIcon.vue'
import { t } from '../i18n/index.js'

const props = defineProps({
  state: { type: String, default: 'idle' },
  label: { type: String, default: '' },
})

const normalized = computed(() => (props.state || 'idle').toLowerCase())

const displayLabel = computed(() => {
  if (props.label) return props.label
  const s = normalized.value
  if (s === 'idle' || s === 'ready' || s === 'ok') return t('status.ready')
  if (s === 'running_sync' || s === 'syncing') return t('status.syncing')
  if (s === 'external') return t('status.external')
  if (s === 'pending_debounce' || s === 'pending') return t('status.pending')
  if (s === 'paused') return t('status.paused')
  if (s === 'locked') return t('status.locked')
  if (s === 'backoff' || s === 'retrying') return t('status.retrying')
  if (['needs_attention', 'problem', 'error'].includes(s)) return t('status.attention')
  if (s === 'initialized') return t('status.uninitialized')
  if (s === 'unknown') return t('status.unknown')
  if (s === 'healthy' || s === 'degraded' || s === 'critical') return t('status.' + s)
  if (['managed', 'ignored_protected', 'ignored_disposable', 'unsupported_link'].includes(s)) return t('ignore.disposition.' + s)
  if (['running', 'completed', 'failed'].includes(s)) return t('outcome.' + s)
  return props.state
})

const tone = computed(() => {
  const s = normalized.value
  if (['ok', 'idle', 'ready', 'connected', 'completed', 'succeeded', 'healthy', 'managed'].includes(s)) {
    return 'ok'
  }
  if (['running_sync', 'syncing', 'running', 'connecting', 'external'].includes(s)) {
    return 'info'
  }
  if (['paused', 'locked', 'backoff', 'reconnecting', 'warning', 'degraded', 'ignored_protected', 'ignored_disposable', 'unsupported_link',
    'queued', 'pending', 'pending_debounce', 'needs_attention', 'problem'].includes(s)) {
    return 'warn'
  }
  if (['error', 'failed', 'offline', 'conflict', 'disconnected', 'critical'].includes(s)) {
    return 'error'
  }
  return 'muted'
})

const iconName = computed(() => {
  const s = normalized.value
  if (s === 'paused') return 'pause'
  if (s === 'locked') return 'lock-keyhole'
  if (['running_sync', 'syncing', 'running', 'connecting', 'reconnecting'].includes(s)) return 'refresh-cw'
  if (['offline', 'disconnected'].includes(s)) return 'wifi-off'
  if (['needs_attention', 'problem', 'warning', 'degraded', 'conflict', 'backoff', 'retrying', 'pending', 'pending_debounce', 'queued'].includes(s)) {
    return 'triangle-alert'
  }
  if (['error', 'failed', 'critical'].includes(s)) return 'circle-x'
  if (tone.value === 'ok') return 'circle-check'
  return 'info'
})

const isSpinning = computed(() =>
  ['running_sync', 'syncing', 'running', 'connecting', 'reconnecting'].includes(normalized.value)
)
</script>

<template>
  <span class="k-badge" :class="`k-badge--${tone}`">
    <UiIcon :name="iconName" :size="13" :spin="isSpinning" class="k-badge-ico" />
    <span>{{ displayLabel }}</span>
  </span>
</template>

<style scoped>
.k-badge {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding: 0;
  border: 0;
  background: transparent;
  color: var(--k-text-muted);
  font-size: var(--k-font-xs);
  font-weight: 500;
  line-height: 1.4;
  white-space: nowrap;
}

.k-badge-ico {
  flex: none;
}

.k-badge--ok {
  color: var(--k-text-muted);
}

.k-badge--ok .k-badge-ico {
  color: var(--k-ok);
}

.k-badge--info {
  color: var(--k-text);
}

.k-badge--info .k-badge-ico {
  color: var(--k-info);
}

.k-badge--warn {
  color: var(--k-warn);
}

.k-badge--error {
  color: var(--k-error);
}

.k-badge--muted {
  color: var(--k-text-faint);
}
</style>
