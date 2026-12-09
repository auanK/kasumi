<script setup>
import { onMounted, ref } from 'vue'
import ErrorBanner from '../../shared/ui/ErrorBanner.vue'
import StatusBadge from '../../shared/ui/StatusBadge.vue'
import UiIcon from '../../shared/ui/UiIcon.vue'
import UiSkeleton from '../../shared/ui/UiSkeleton.vue'
import { fetchDiagnostics } from '../../entities/profile/profiles.js'
import { formatBytes } from '../../shared/lib/format.js'
import { useI18n } from '../../shared/i18n/index.js'

const { t } = useI18n()
const emit = defineEmits(['open-recovery'])

const data = ref(null)
const loading = ref(false)
const error = ref('')

function formatRclone(rclone) {
  if (!rclone?.found) return t('diagnostics.notDetected')
  const ver = rclone.version ? String(rclone.version).replace(/^v/i, '') : '?'
  const suffix = rclone.meets_minimum === false && rclone.minimum_version
    ? ` (${t('diagnostics.minimum', { version: rclone.minimum_version })})`
    : ''
  return `v${ver}${suffix}`
}

function formatIgnoreStatus(entry) {
  if (!entry?.ignore_file_present) return t('diagnostics.ignoreNone')
  if (entry.ignore_file_valid === false) {
    return entry.ignore_error_detail
      ? `${t('diagnostics.ignoreInvalid')} (${entry.ignore_error_line}: ${entry.ignore_error_detail})`
      : t('diagnostics.ignoreInvalid')
  }
  return t('diagnostics.ignorePresent')
}

function formatHealth(entry) {
  if (entry?.healthy) return 'OK'
  const parts = [entry?.detail, entry?.daemon_error].filter(Boolean)
  return parts.length ? parts.join('; ') : t('diagnostics.issues')
}

async function load() {
  loading.value = true
  error.value = ''
  try {
    data.value = await fetchDiagnostics()
  } catch (err) {
    error.value = err
  } finally {
    loading.value = false
  }
}

onMounted(load)
</script>

<template>
  <div class="k-stack">
    <div class="k-row k-row--between">
      <StatusBadge
        v-if="data"
        :state="data.overall_ok ? 'ok' : 'warning'"
        :label="data.overall_ok ? 'OK' : t('diagnostics.issues')"
      />
      <button type="button" class="k-btn k-btn--compact" :disabled="loading" @click="load">
        <UiIcon name="refresh-cw" :size="16" :spin="loading" />
        {{ t('common.refresh') }}
      </button>
    </div>

    <ErrorBanner v-if="error" :error="error" fallback-key="diagnostics.loadFailed" />
    <div v-if="loading" class="k-card k-card-body">
      <UiSkeleton :rows="4" />
    </div>

    <template v-else-if="data">
      <div class="k-card k-card-body">
        <dl class="k-facts k-facts--split">
          <dt><UiIcon name="monitor" :size="16" class="k-fact-ico" /><span>{{ t('diagnostics.os') }}</span></dt>
          <dd class="k-mono">{{ data.os_name || '—' }}</dd>
          <dt><UiIcon name="hard-drive" :size="16" class="k-fact-ico" /><span>{{ t('diagnostics.freeSpace') }}</span></dt>
          <dd class="k-mono">{{ formatBytes(data.app_data_free_bytes) }}</dd>
          <dt><UiIcon name="database" :size="16" class="k-fact-ico" /><span>{{ t('diagnostics.dataFolder') }}</span></dt>
          <dd class="k-mono k-path" :title="data.app_data_dir">{{ data.app_data_dir || '—' }}</dd>
          <dt><UiIcon name="plug-zap" :size="16" class="k-fact-ico" /><span>rclone</span></dt>
          <dd class="k-mono">{{ formatRclone(data.rclone) }}</dd>
        </dl>
      </div>

      <table v-if="Array.isArray(data.profiles) && data.profiles.length > 0" class="k-table">
        <thead>
          <tr>
            <th>{{ t('diagnostics.profile') }}</th>
            <th>{{ t('diagnostics.keyStorage') }}</th>
            <th>.kasumiignore</th>
            <th>{{ t('diagnostics.health') }}</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="p in data.profiles" :key="p.profile?.name || p.detail">
            <td class="k-mono">{{ p.profile?.name || '—' }}</td>
            <td class="k-mono">{{ p.profile?.key_storage || '—' }}</td>
            <td class="k-mono">{{ formatIgnoreStatus(p) }}</td>
            <td>{{ formatHealth(p) }}</td>
          </tr>
        </tbody>
      </table>
    </template>

    <div class="k-card k-card-body k-row k-row--between k-row--wrap">
      <div class="k-stack k-stack--xs">
        <strong class="k-row k-row--sm">
          <UiIcon name="life-buoy" :size="16" class="k-muted" />
          <span>{{ t('offlineRecovery.title') }}</span>
        </strong>
        <p class="k-text-xs k-muted">{{ t('offlineRecovery.intro') }}</p>
      </div>
      <button type="button" class="k-btn k-btn--compact" @click="emit('open-recovery')">
        <UiIcon name="life-buoy" :size="16" />
        <span>{{ t('hub.offlineRecovery') }}</span>
      </button>
    </div>
  </div>
</template>
