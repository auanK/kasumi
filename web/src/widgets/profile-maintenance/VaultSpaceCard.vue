<script setup>
import { computed, onDeactivated, onUnmounted, ref, watch } from 'vue'
import ErrorBanner from '../../shared/ui/ErrorBanner.vue'
import StatusBadge from '../../shared/ui/StatusBadge.vue'
import UiIcon from '../../shared/ui/UiIcon.vue'
import UiSkeleton from '../../shared/ui/UiSkeleton.vue'
import { cachedRemoteReading, fetchRemoteHealth, fetchRemoteSummary } from '../../entities/inspection/remote.js'
import { useI18n } from '../../shared/i18n/index.js'
import { formatBytes, formatTimestamp } from '../../shared/lib/format.js'

const { t } = useI18n()

const props = defineProps({
  profile: { type: String, required: true },
})
const emit = defineEmits(['loading'])

function cachedForProfile(profile) {
  const space = cachedRemoteReading(profile, 'summary')
  const health = cachedRemoteReading(profile, 'health')
  return { space: space?.value, spaceAt: space?.readAt, health: health?.value, healthAt: health?.readAt }
}

const reading = ref(cachedForProfile(props.profile))
const loading = ref('')
const error = ref(null)
let request

const health = computed(() => reading.value?.health || null)
const healthReasons = computed(() => {
  const h = health.value
  if (!h) return []
  if (Array.isArray(h.structured_reasons) && h.structured_reasons.length > 0) {
    return h.structured_reasons.map((item) => {
      const code = item.code || ''
      const reasonKey = `maintenance.healthReason.${code}`
      const actionKey = `maintenance.healthAction.${code}`
      const translatedReason = t(reasonKey, { count: item.count ?? 0 })
      const translatedAction = t(actionKey)
      return {
        code,
        count: item.count ?? 0,
        text: translatedReason !== reasonKey ? translatedReason : (item.detail || code),
        action: translatedAction !== actionKey ? translatedAction : '',
      }
    })
  }
  if (Array.isArray(h.reasons) && h.reasons.length > 0) {
    return h.reasons.map((reason) => ({
      code: '',
      count: 0,
      text: String(reason),
      action: '',
    }))
  }
  return []
})

watch(() => props.profile, (profile) => {
  request?.abort()
  loading.value = ''
  error.value = null
  emit('loading', false)
  reading.value = cachedForProfile(profile)
})

async function load(kind) {
  if (!props.profile || loading.value) return
  const profile = props.profile
  request?.abort()
  const controller = new AbortController()
  request = controller
  const { signal } = controller
  loading.value = kind
  emit('loading', true)
  error.value = null
  try {
    const fetchReading = kind === 'space' ? fetchRemoteSummary : fetchRemoteHealth
    const result = await fetchReading(profile, signal, { refresh: true })
    if (signal.aborted) return
    reading.value = { ...reading.value, [kind]: result, [kind + 'At']: Date.now() }
  } catch (err) {
    if (!signal.aborted) error.value = err
  } finally {
    if (!signal.aborted) {
      loading.value = ''
      emit('loading', false)
    }
  }
}

onDeactivated(() => {
  request?.abort()
  loading.value = ''
})
onUnmounted(() => request?.abort())
</script>

<template>
  <section class="k-card">
    <header class="k-card-header">
      <span class="k-row k-row--sm">
        <UiIcon name="hard-drive" :size="16" class="k-muted" />
        <strong>{{ t('maintenance.spaceTitle') }}</strong>
      </span>
      <div class="k-row">
        <StatusBadge v-if="reading.health?.state" :state="reading.health.state" />
      </div>
    </header>

    <div class="k-card-body k-stack">
      <div class="k-space-actions">
        <button type="button" class="k-btn k-btn--compact" :disabled="Boolean(loading)" @click="load('space')">
          <UiIcon name="hard-drive" :size="16" />
          {{ t(loading === 'space' ? 'common.loading' : 'maintenance.measureSpace') }}
        </button>
        <button type="button" class="k-btn k-btn--compact" :disabled="Boolean(loading)" @click="load('health')">
          <UiIcon name="heart-pulse" :size="16" />
          {{ t(loading === 'health' ? 'common.loading' : 'maintenance.checkHealth') }}
        </button>
      </div>
      <ErrorBanner v-if="error" :error="error" fallback-key="errors.generic" compact />
      <UiSkeleton v-if="loading" :rows="2" />

      <dl v-if="reading.space" class="k-facts k-facts--split">
        <dt><UiIcon name="folder" :size="15" class="k-fact-ico" /><span>{{ t('maintenance.spaceTree') }}</span></dt>
        <dd class="k-mono">
          {{ formatBytes(reading.space.space_usage?.current_content_bytes) }}
        </dd>
        <dt><UiIcon name="history" :size="15" class="k-fact-ico" /><span>{{ t('maintenance.spaceHistory') }}</span></dt>
        <dd class="k-mono">
          {{ formatBytes(reading.space.space_usage?.retained_content_bytes) }}
        </dd>
        <dt><UiIcon name="archive" :size="15" class="k-fact-ico" /><span>{{ t('maintenance.spaceOrphans') }}</span></dt>
        <dd class="k-mono">
          {{ formatBytes(reading.space.space_usage?.orphan_content_bytes) }}
        </dd>
      </dl>

      <div v-if="health" class="k-stack--sm" role="status">
        <div class="k-muted k-text-xs">
          {{
            t('maintenance.healthCounts', {
              missing: health.missing_content_count ?? 0,
              writers: health.writer_count ?? health.active_writer_count ?? 0,
              orphans: health.orphan_count ?? health.orphan_content_count ?? 0,
            })
          }}
        </div>
        <div v-if="(health.healthy || health.state === 'healthy') && !healthReasons.length" class="k-alert k-alert--ok k-text-sm">
          {{ t('maintenance.healthAllGood') }}
        </div>
        <ul v-else-if="healthReasons.length" class="k-health-reasons k-stack--sm">
          <li
            v-for="(reason, idx) in healthReasons"
            :key="reason.code || idx"
            class="k-alert k-text-sm"
            :class="health.state === 'critical' ? 'k-alert--error' : 'k-alert--warn'"
          >
            <div><strong>{{ reason.text }}</strong></div>
            <div v-if="reason.action" class="k-text-xs k-muted">
              {{ t('maintenance.healthRecommendedAction') }}: {{ reason.action }}
            </div>
          </li>
        </ul>
      </div>

      <span v-if="reading.spaceAt" class="k-muted k-text-xs">{{ t('maintenance.spaceReadAt', { time: formatTimestamp(reading.spaceAt) }) }}</span>
      <span v-if="reading.healthAt" class="k-muted k-text-xs">{{ t('maintenance.healthReadAt', { time: formatTimestamp(reading.healthAt) }) }}</span>
    </div>
  </section>
</template>

<style scoped>
.k-space-actions {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(120px, 1fr));
  gap: 8px;
}
.k-space-actions .k-btn {
  width: 100%;
  justify-content: center;
}
.k-health-reasons {
  list-style: none;
  margin: 0;
  padding: 0;
}
</style>
