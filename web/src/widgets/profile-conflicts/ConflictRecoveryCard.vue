<script setup>
import { onUnmounted, ref, watch } from 'vue'
import { applyConflictRecovery, buildConflictRecoveryDownloadUrl, listConflictRecovery } from '../../features/resolve-conflicts/conflicts.js'
import { useI18n } from '../../shared/i18n/index.js'
import ConfirmModal from '../../shared/ui/ConfirmModal.vue'
import ErrorBanner from '../../shared/ui/ErrorBanner.vue'

const props = defineProps({
  profile: { type: String, required: true },
  blockedReason: { type: String, default: '' },
  revision: { type: Number, default: 0 },
})
const emit = defineEmits(['updated'])
const { t } = useI18n()
const open = ref(false)
const entries = ref(null)
const loading = ref(false)
const busy = ref(false)
const error = ref(null)
const selection = ref(null)
const name = ref('')
const notice = ref('')
let request

async function load() {
  request?.abort()
  request = new AbortController()
  const { signal } = request
  loading.value = true
  error.value = null
  try {
    const response = await listConflictRecovery(props.profile, signal)
    if (!signal.aborted) entries.value = response.entries
  } catch (err) {
    if (!signal.aborted) error.value = err
  } finally {
    if (!signal.aborted) loading.value = false
  }
}

function toggle() {
  open.value = !open.value
  if (open.value) load()
}

function prompt(entry, action) {
  name.value = ''
  notice.value = ''
  error.value = null
  selection.value = { entry, action }
}

async function apply() {
  if (!selection.value || busy.value || props.blockedReason) return
  const { entry, action } = selection.value
  busy.value = true
  error.value = null
  try {
    await applyConflictRecovery(props.profile, entry.path, action, name.value)
    entries.value = entries.value.filter(({ path }) => path !== entry.path)
    notice.value = t(action === 'restore' ? 'conflicts.recoveryRestored' : 'conflicts.recoveryRemoved')
    selection.value = null
    emit('updated')
  } catch (err) {
    error.value = err
  } finally {
    busy.value = false
  }
}

const basename = (path) => path.split('/').at(-1)
watch(() => props.revision, () => {
  if (open.value && !busy.value) load()
})
onUnmounted(() => request?.abort())
</script>

<template>
  <section class="k-card k-saved-conflicts">
    <header class="k-card-header">
      <button type="button" class="k-btn k-btn--compact" :aria-expanded="open" :disabled="busy" @click="toggle">
        {{ t('conflicts.recoveryTitle') }}
      </button>
    </header>
    <div v-if="open" class="k-card-body k-stack k-saved-conflicts-body">
      <p v-if="notice" role="status">{{ notice }}</p>
      <ErrorBanner v-if="error && !selection" :error="error" fallback-key="errors.generic" compact />
      <p v-if="loading" role="status">{{ t('common.loading') }}</p>
      <p v-else-if="entries?.length === 0" role="status">{{ t('conflicts.recoveryEmpty') }}</p>
      <ul v-else-if="entries?.length" class="k-stack k-saved-conflicts-list">
        <li v-for="entry in entries" :key="entry.path" class="k-stack">
          <code>{{ entry.path }}</code>
          <details v-if="entry.directory && entry.files.length">
            <summary>{{ t('conflicts.recoveryDirectoryFiles') }}</summary>
            <ul>
              <li v-for="file in entry.files" :key="file">
                <a :href="buildConflictRecoveryDownloadUrl(profile, file)" :aria-label="file">
                  {{ file.slice(entry.path.length + 1) }}
                </a>
              </li>
            </ul>
          </details>
          <div class="k-row k-row--wrap">
            <a v-if="!entry.directory" class="k-btn k-btn--compact" :href="buildConflictRecoveryDownloadUrl(profile, entry.path)">
              {{ t('maintenance.recoveryDownload') }}
            </a>
            <button type="button" class="k-btn k-btn--compact" :disabled="busy || Boolean(blockedReason)" @click="prompt(entry, 'restore')">
              {{ t('conflicts.recoveryRestore') }}
            </button>
            <button type="button" class="k-btn k-btn--danger k-btn--compact" :disabled="busy || Boolean(blockedReason)" @click="prompt(entry, 'remove')">
              {{ t('conflicts.recoveryDelete') }}
            </button>
          </div>
        </li>
      </ul>
    </div>
    <ConfirmModal v-if="selection" open :busy="busy" :blocked-reason="blockedReason"
      :danger="selection.action === 'remove'"
      :title="t(selection.action === 'restore' ? 'conflicts.recoveryRestore' : 'conflicts.recoveryDelete')"
      :message="t(selection.action === 'restore' ? 'conflicts.recoveryRestoreHint' : 'conflicts.recoveryDeleteHint')"
      @close="!busy && (selection = null)" @confirm="apply">
      <div class="k-stack k-saved-conflicts-modal">
        <code>{{ selection.action === 'restore' ? selection.entry.restore_path : selection.entry.path }}</code>
        <label v-if="selection.action === 'restore'">
          {{ t('conflicts.recoveryAlternateName') }}
          <input v-model="name" type="text" class="k-input" :disabled="busy" :placeholder="basename(selection.entry.restore_path)">
        </label>
        <p v-if="error?.code === 'restore_target_exists'" class="k-alert k-alert--warn" role="alert">
          {{ t('conflicts.recoveryTargetExists') }}
        </p>
        <ErrorBanner v-else-if="error" :error="error" fallback-key="errors.generic" compact />
      </div>
    </ConfirmModal>
  </section>
</template>

<style scoped>
.k-saved-conflicts {
  margin: 0.5rem;
  flex-shrink: 0;
}
.k-saved-conflicts-body {
  max-block-size: 35vh;
  overflow: auto;
}
.k-saved-conflicts-list {
  list-style: none;
  padding: 0;
  margin: 0;
}
.k-saved-conflicts-list code,
.k-saved-conflicts-list a,
.k-saved-conflicts-modal code {
  overflow-wrap: anywhere;
}
</style>
