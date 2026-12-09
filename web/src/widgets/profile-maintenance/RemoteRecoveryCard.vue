<script setup>
import { onDeactivated, onUnmounted, ref } from 'vue'
import { buildUnknownRemoteDownloadUrl, fetchUnknownRemoteObjects, removeUnknownRemoteObjects } from '../../entities/inspection/remote.js'
import { startMaintenanceJob } from '../../entities/job/maintenance.js'
import { useI18n } from '../../shared/i18n/index.js'
import ConfirmModal from '../../shared/ui/ConfirmModal.vue'
import ErrorBanner from '../../shared/ui/ErrorBanner.vue'

const props = defineProps({
  profile: { type: String, required: true },
  disabled: { type: Boolean, default: false },
})

const { t } = useI18n()
const emit = defineEmits(['job-created', 'working'])
const objects = ref(null)
const loading = ref(false)
const error = ref(null)
const selected = ref([])
const confirming = ref(false)
const removing = ref(false)
const removedCount = ref(0)
let request

async function load() {
  if (props.disabled || loading.value || removing.value) return
  request = new AbortController()
  const { signal } = request
  loading.value = true
  error.value = null
  objects.value = null
  selected.value = []
  removedCount.value = 0
  try {
    const report = await fetchUnknownRemoteObjects(props.profile, signal)
    if (!signal.aborted) objects.value = report.objects
  } catch (err) {
    if (!signal.aborted) error.value = err
  } finally {
    if (!signal.aborted) loading.value = false
  }
}

async function remove() {
  if (props.disabled || removing.value || !selected.value.length) return
  confirming.value = false
  removing.value = true
  emit('working', true)
  error.value = null
  removedCount.value = 0
  try {
    const report = await removeUnknownRemoteObjects(props.profile, selected.value)
    const removed = new Set(report.removed)
    removedCount.value = removed.size
    objects.value = objects.value.filter(({ identifier }) => !removed.has(identifier))
    selected.value = selected.value.filter((identifier) => !removed.has(identifier))
    if (report.stopped_reason) {
      error.value = new Error(report.stopped_reason)
      return
    }
    try {
      emit('job-created', await startMaintenanceJob(props.profile, 'gc', { dry_run: true }))
    } catch {
      error.value = new Error(t('maintenance.recoveryGcFailed'))
    }
  } catch (err) {
    error.value = err
  } finally {
    removing.value = false
    emit('working', false)
  }
}

function abort() {
  request?.abort()
  loading.value = false
}
onDeactivated(abort)
onUnmounted(abort)
</script>

<template>
  <section class="k-card">
    <header class="k-card-header">
      <strong>{{ t('maintenance.recoveryTitle') }}</strong>
      <button type="button" class="k-btn k-btn--compact" :disabled="disabled || loading || removing" @click="load">
        {{ t(loading ? 'common.loading' : 'maintenance.recoveryInspect') }}
      </button>
    </header>
    <div v-if="error || objects" class="k-card-body k-stack">
      <ErrorBanner v-if="error" :error="error" fallback-key="errors.generic" compact />
      <p v-if="removedCount" role="status">{{ t('maintenance.recoveryRemoved', { count: removedCount }) }}</p>
      <template v-if="objects?.length">
        <p class="k-muted k-text-sm">{{ t('maintenance.recoveryRawDownload') }}</p>
        <ul class="k-recovery-objects">
          <li v-for="object in objects" :key="object.identifier" class="k-row k-row--between k-row--wrap">
            <label class="k-row k-recovery-id">
              <input v-model="selected" type="checkbox" :value="object.identifier"
                :disabled="disabled || removing || (selected.length >= 100 && !selected.includes(object.identifier))">
              <code class="k-recovery-id">{{ object.identifier }}</code>
            </label>
            <a v-if="!disabled && !removing" class="k-btn k-btn--compact"
              :href="buildUnknownRemoteDownloadUrl(profile, object.identifier)"
              :aria-label="t('maintenance.recoveryDownloadObject', { identifier: object.identifier })">
              {{ t('maintenance.recoveryDownload') }}
            </a>
          </li>
        </ul>
        <button type="button" class="k-btn k-btn--danger" :disabled="disabled || removing || !selected.length"
          @click="confirming = true">{{ t('maintenance.recoveryRemove') }}</button>
      </template>
      <p v-else-if="objects" class="k-muted k-text-sm" role="status">{{ t('maintenance.recoveryEmpty') }}</p>
    </div>
    <ConfirmModal :open="confirming" :title="t('maintenance.recoveryRemove')"
      :message="t('maintenance.recoveryRemoveWarning')" :confirm-label="t('maintenance.recoveryRemove')" danger
      :blocked-reason="disabled ? t('common.loading') : ''" @close="confirming = false" @confirm="remove">
      <ul class="k-recovery-objects">
        <li v-for="identifier in selected" :key="identifier"><code class="k-recovery-id">{{ identifier }}</code></li>
      </ul>
    </ConfirmModal>
  </section>
</template>

<style scoped>
.k-recovery-objects {
  list-style: none;
  margin: 0;
  padding: 0;
  max-block-size: 18rem;
  overflow: auto;
}
.k-recovery-objects > li {
  padding-block: 0.5rem;
}
.k-recovery-id {
  overflow-wrap: anywhere;
  min-inline-size: 0;
}
</style>
