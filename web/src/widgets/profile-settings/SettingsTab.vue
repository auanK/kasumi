<script setup>
import { connectionOverridesPayload, validateSettings } from './settingsForm.js'
import { computed, onUnmounted, reactive, ref, watch } from 'vue'
import ConfirmModal from '../../shared/ui/ConfirmModal.vue'
import ErrorBanner from '../../shared/ui/ErrorBanner.vue'
import StatusBadge from '../../shared/ui/StatusBadge.vue'
import UiIcon from '../../shared/ui/UiIcon.vue'
import VaultIcon from '../../entities/profile/ui/VaultIcon.vue'
import VaultIconPickerModal from '../../features/profile-icon/VaultIconPickerModal.vue'
import { resolveVaultPresetLabel } from '../../shared/icons/papirus.js'
import { lockProfile } from '../../entities/daemon/daemon.js'
import {
  deleteProfile,
  deleteProfileIcon,
  listRcloneRemotes,
  testProfileConnection,
  updateProfile,
  uploadProfileIcon,
} from '../../entities/profile/profiles.js'
import { pushToast } from '../../shared/ui/useToasts.js'
import { useProfileActivity } from '../../entities/profile/useProfileActivity.js'
import { useI18n } from '../../shared/i18n/index.js'
import { translateApiError } from '../../shared/lib/errors.js'
import ProfileCloneRenameModal from '../../features/manage-profile/ProfileCloneRenameModal.vue'
import ProfileKeyModal from '../../features/manage-profile/ProfileKeyModal.vue'
import ProfileStorageModal from '../../features/manage-profile/ProfileStorageModal.vue'

const { t } = useI18n()

const props = defineProps({
  profile: { type: Object, default: null },
  daemonState: { type: Object, default: null },
})

const emit = defineEmits(['refresh', 'open-unlock', 'deleted', 'renamed', 'cloned'])

const remotes = ref([])
const busy = ref(false)
const testing = ref(false)
const testResult = ref(null)
const testStale = ref(false)
const error = ref(null)
const iconError = ref(null)
const fieldErrors = reactive({})
const { blockedReason } = useProfileActivity(() => props.profile?.name)
const disabled = computed(() => busy.value || Boolean(blockedReason.value))

const storageModalOpen = ref(false)
const keyModalOpen = ref(false)
const iconPickerOpen = ref(false)
const cloneRenameModal = ref({ open: false, mode: 'clone' })
const deleteOpen = ref(false)
const localDirConfirmOpen = ref(false)

const ALLOWED_ICON_EXTS = new Set(['png', 'ico', 'webp', 'jpg', 'jpeg', 'bmp', 'svg'])
const ALLOWED_ICON_MIME = new Set([
  'image/png',
  'image/x-icon',
  'image/vnd.microsoft.icon',
  'image/webp',
  'image/jpeg',
  'image/bmp',
  'image/svg+xml',
])

const form = reactive({
  local_dir: '',
  remote_dir: '',
  min_history_depth: 50,
  min_history_age_hours: 168,
  sync_interval_seconds: 300,
  watch_enabled: true,
  paused: false,
  bandwidth_limit: '',
  transfer_concurrency: '',
  rclone_config: '',
  allow_empty_local: false,
  icon: '',
})

const iconFileInput = ref(null)
const savedCustomIcon = ref('')
const pendingIconFile = ref(null)
const pendingIconPreviewUrl = ref('')
const pendingRemoveCustomIcon = ref(false)
let hydrating = false

const isCustomIcon = computed(
  () => Boolean(pendingIconFile.value) || form.icon.startsWith('custom:') || (Boolean(savedCustomIcon.value) && !pendingRemoveCustomIcon.value)
)
const customOptionValue = computed(() => (form.icon.startsWith('custom:') ? form.icon : savedCustomIcon.value))
const iconOptions = computed(() => {
  const opts = [
    { value: '', key: 'settings.iconAuto' },
    { value: 'preset:default', key: 'settings.iconDefault' },
  ]
  if (form.icon?.startsWith('preset:') && form.icon !== 'preset:default') {
    opts.push({
      value: form.icon,
      key: '',
      label: resolveVaultPresetLabel(form.icon, t),
    })
  }
  return opts
})

function onIconSelectChange(event) {
  const next = event.target.value
  if (next === '__browse__') {
    event.target.value = form.icon
    iconPickerOpen.value = true
    return
  }
  form.icon = next
}

const isLocked = computed(() => Boolean(props.daemonState?.locked))
const isMemoryMode = computed(() => props.profile?.key_storage === 'memory')

let remotesRequest = null
let actionRequest = null

function clearPendingIconPreview() {
  if (pendingIconPreviewUrl.value && typeof URL !== 'undefined' && URL.revokeObjectURL) {
    URL.revokeObjectURL(pendingIconPreviewUrl.value)
  }
  pendingIconPreviewUrl.value = ''
  pendingIconFile.value = null
}

function clearFieldErrors() {
  for (const key of Object.keys(fieldErrors)) {
    delete fieldErrors[key]
  }
}

function abortRequests() {
  remotesRequest?.abort()
  remotesRequest = null
  actionRequest?.abort()
  actionRequest = null
}

onUnmounted(() => {
  abortRequests()
  clearPendingIconPreview()
})

function hydrateForm(prof) {
  if (!prof) return
  hydrating = true
  try {
    form.local_dir = prof.local_dir || ''
    form.remote_dir = prof.remote_dir || ''
    form.min_history_depth = prof.min_history_depth ?? 50
    form.min_history_age_hours = prof.min_history_age_hours ?? 168
    form.sync_interval_seconds = prof.sync_interval_seconds ?? 300
    form.watch_enabled = prof.watch_enabled ?? true
    form.paused = Boolean(prof.paused)
    form.bandwidth_limit = prof.bandwidth_limit || ''
    form.transfer_concurrency = prof.transfer_concurrency ?? ''
    form.rclone_config = prof.rclone_config || ''
    form.allow_empty_local = false
    form.icon = prof.icon === 'auto' ? '' : (prof.icon || '')
    savedCustomIcon.value = form.icon.startsWith('custom:') ? form.icon : ''
  } finally {
    hydrating = false
  }
}

function resetFormFromProfile() {
  clearPendingIconPreview()
  clearFieldErrors()
  pendingRemoveCustomIcon.value = false
  localDirConfirmOpen.value = false
  error.value = null
  iconError.value = null
  testResult.value = null
  testStale.value = false
  hydrateForm(props.profile)
}

const isDirty = computed(() => {
  const prof = props.profile
  if (!prof) return false
  const profIcon = prof.icon === 'auto' ? '' : (prof.icon || '')
  const profConcurrency = prof.transfer_concurrency ?? ''
  return (
    form.local_dir.trim() !== (prof.local_dir || '').trim() ||
    form.remote_dir.trim() !== (prof.remote_dir || '').trim() ||
    Number(form.min_history_depth) !== (prof.min_history_depth ?? 50) ||
    Number(form.min_history_age_hours) !== (prof.min_history_age_hours ?? 168) ||
    Number(form.sync_interval_seconds) !== (prof.sync_interval_seconds ?? 300) ||
    Boolean(form.watch_enabled) !== Boolean(prof.watch_enabled ?? true) ||
    Boolean(form.paused) !== Boolean(prof.paused) ||
    form.bandwidth_limit.trim() !== (prof.bandwidth_limit || '').trim() ||
    String(form.transfer_concurrency ?? '') !== String(profConcurrency) ||
    form.rclone_config.trim() !== (prof.rclone_config || '').trim() ||
    Boolean(form.allow_empty_local) ||
    form.icon !== profIcon ||
    Boolean(pendingIconFile.value) ||
    Boolean(pendingRemoveCustomIcon.value)
  )
})

watch(
  () => props.profile?.name,
  async (name) => {
    abortRequests()
    localDirConfirmOpen.value = false
    busy.value = false
    testing.value = false
    resetFormFromProfile()
    if (!name || !props.profile) return
    const controller = new AbortController()
    remotesRequest = controller
    try {
      const res = await listRcloneRemotes({ signal: controller.signal })
      if (!controller.signal.aborted && props.profile?.name === name) {
        remotes.value = Array.isArray(res?.remotes) ? res.remotes : []
      }
    } catch {
      if (!controller.signal.aborted && props.profile?.name === name) {
        remotes.value = []
      }
    }
  },
  { immediate: true }
)

watch(
  () => props.profile?.icon,
  (nextIcon) => {
    if (!props.profile || pendingIconFile.value || pendingRemoveCustomIcon.value) return
    const normalized = nextIcon === 'auto' ? '' : (nextIcon || '')
    hydrating = true
    form.icon = normalized
    savedCustomIcon.value = normalized.startsWith('custom:') ? normalized : ''
    hydrating = false
  }
)

watch(
  () => props.daemonState?.paused ?? props.profile?.paused,
  (nextPaused) => {
    if (typeof nextPaused === 'boolean' && nextPaused !== form.paused) {
      form.paused = nextPaused
    }
  }
)

watch(
  [() => form.local_dir, () => form.remote_dir, () => form.rclone_config, () => form.bandwidth_limit],
  () => {
    if (hydrating) return
    delete fieldErrors.local_dir
    delete fieldErrors.remote_dir
    delete fieldErrors.rclone_config
    delete fieldErrors.bandwidth_limit
    error.value = null
    if (testResult.value) {
      testResult.value = null
      testStale.value = true
    }
  }
)

watch(
  [() => form.sync_interval_seconds, () => form.transfer_concurrency],
  () => {
    if (hydrating) return
    delete fieldErrors.sync_interval_seconds
    delete fieldErrors.concurrency
    error.value = null
  }
)

async function saveSettings(confirmLocalDirChange = false) {
  if (!props.profile || disabled.value) return
  clearFieldErrors()
  Object.assign(fieldErrors, validateSettings(form, t))
  if (Object.keys(fieldErrors).length) {
    const firstMsg = Object.values(fieldErrors)[0]
    error.value = typeof firstMsg === 'string'
      ? { message: firstMsg, hint: '', technical: '', isCancelled: false }
      : firstMsg
    return
  }
  const trimmedLocal = form.local_dir.trim()
  const localDirChanged = trimmedLocal !== (props.profile.local_dir || '').trim()
  if (localDirChanged && confirmLocalDirChange !== true) {
    localDirConfirmOpen.value = true
    return
  }
  const targetName = props.profile.name
  busy.value = true
  error.value = null
  iconError.value = null
  const trimmedRemote = form.remote_dir.trim()
  const trimmedRclone = form.rclone_config.trim()
  const pathsChanged =
    trimmedLocal !== (props.profile.local_dir || '').trim() ||
    trimmedRemote !== (props.profile.remote_dir || '').trim() ||
    trimmedRclone !== (props.profile.rclone_config || '').trim()

  try {
    const uploadingIcon = Boolean(pendingIconFile.value)
    const removingIcon = !uploadingIcon && Boolean(pendingRemoveCustomIcon.value)
    const iconValue = uploadingIcon
      ? (props.profile.icon || '')
      : (removingIcon && (form.icon || '').startsWith('custom:') ? '' : (form.icon || ''))

    await updateProfile(targetName, {
      local_dir: trimmedLocal,
      remote_dir: trimmedRemote,
      min_history_depth: Number(form.min_history_depth),
      min_history_age_hours: Number(form.min_history_age_hours),
      sync_interval_seconds: Number(form.sync_interval_seconds),
      watch_enabled: Boolean(form.watch_enabled),
      paused: Boolean(form.paused),
      bandwidth_limit: form.bandwidth_limit.trim() ? form.bandwidth_limit.trim() : null,
      transfer_concurrency:
        form.transfer_concurrency === '' ? null : Number(form.transfer_concurrency),
      rclone_config: trimmedRclone ? trimmedRclone : null,
      allow_empty_local: Boolean(form.allow_empty_local),
      icon: iconValue,
      verify: pathsChanged,
    })
    if (props.profile?.name !== targetName) return

    if (uploadingIcon) {
      try {
        const iconRes = await uploadProfileIcon(targetName, pendingIconFile.value)
        if (props.profile?.name !== targetName) return
        if (iconRes?.icon) {
          form.icon = iconRes.icon
          savedCustomIcon.value = iconRes.icon
        }
        clearPendingIconPreview()
      } catch (err) {
        if (props.profile?.name === targetName) {
          iconError.value = translateApiError(err, t, 'errors.unsupportedIconFormat')
          testStale.value = false
          emit('refresh')
        }
        return
      }
    } else if (removingIcon) {
      try {
        const rmRes = await deleteProfileIcon(targetName)
        if (props.profile?.name !== targetName) return
        if (!form.icon && rmRes?.icon) form.icon = rmRes.icon
        savedCustomIcon.value = ''
        pendingRemoveCustomIcon.value = false
      } catch (err) {
        if (props.profile?.name === targetName) {
          iconError.value = translateApiError(err, t, 'errors.configFailure')
          testStale.value = false
          emit('refresh')
        }
        return
      }
    }

    if (!form.icon.startsWith('custom:')) {
      savedCustomIcon.value = ''
    }
    testStale.value = false
    pushToast(t('settings.saved'), 'ok')
    emit('refresh')
  } catch (err) {
    if (props.profile?.name === targetName) {
      const translated = translateApiError(err, t, 'errors.configFailure')
      if (translated.field && translated.field !== 'icon') {
        fieldErrors[translated.field] = translated.message
      }
      error.value = translated
    }
  } finally {
    if (props.profile?.name === targetName) busy.value = false
  }
}

async function runConnectionTest() {
  if (!props.profile || disabled.value) return
  if (!form.remote_dir.trim()) {
    fieldErrors.remote_dir = t('errors.backendUnavailable')
    testResult.value = { ok: false, text: t('errors.backendUnavailable') }
    return
  }
  actionRequest?.abort()
  const controller = new AbortController()
  actionRequest = controller
  const targetName = props.profile.name
  busy.value = true
  testing.value = true
  testResult.value = null
  testStale.value = false
  delete fieldErrors.remote_dir
  delete fieldErrors.local_dir
  delete fieldErrors.rclone_config
  try {
    const res = await testProfileConnection(targetName, connectionOverridesPayload(form), {
      signal: controller.signal,
    })
    if (controller.signal.aborted || props.profile?.name !== targetName) return
    if (res?.ready) {
      testResult.value = { ok: true, text: t('settings.connected') }
    } else {
      const translated = res?.code || res?.detail
        ? translateApiError({ code: res.code, message: res.detail }, t, 'errors.backendUnavailable')
        : null
      const msg = translated?.message || t('settings.connectionProblem', { state: res?.vault_state || '—' })
      fieldErrors[translated?.field || 'remote_dir'] = msg
      testResult.value = { ok: false, error: translated || { message: msg, hint: '', technical: res?.detail || '', isCancelled: false } }
    }
  } catch (err) {
    if (!controller.signal.aborted && props.profile?.name === targetName) {
      const translated = translateApiError(err, t, 'errors.backendUnavailable')
      fieldErrors[translated.field || 'remote_dir'] = translated.message
      testResult.value = { ok: false, error: translated }
    }
  } finally {
    if (actionRequest === controller && props.profile?.name === targetName) {
      busy.value = false
      testing.value = false
    }
  }
}

async function handleLock() {
  if (!props.profile || disabled.value) return
  const targetName = props.profile.name
  busy.value = true
  try {
    await lockProfile(targetName)
    if (props.profile?.name !== targetName) return
    pushToast(`${targetName} · ${t('profile.lock')}`, 'ok')
    emit('refresh')
  } catch (err) {
    if (props.profile?.name === targetName) {
      pushToast(translateApiError(err, t, 'overview.actionFailed').message, 'error')
    }
  } finally {
    if (props.profile?.name === targetName) busy.value = false
  }
}

function openIconPicker() {
  if (disabled.value) return
  iconFileInput.value?.click()
}

function handleIconFile(event) {
  const file = event?.target?.files?.[0]
  if (event?.target) event.target.value = ''
  if (!file || !props.profile || disabled.value) return
  iconError.value = null
  const ext = (file.name.split('.').pop() || '').toLowerCase()
  const mime = (file.type || '').toLowerCase()
  if ((mime && !ALLOWED_ICON_MIME.has(mime)) || (ext && !ALLOWED_ICON_EXTS.has(ext))) {
    iconError.value = translateApiError({ code: 'unsupported_icon_format' }, t, 'settings.iconInvalid')
    return
  }
  if (file.size > 512 * 1024) {
    iconError.value = translateApiError({ code: 'icon_too_large' }, t, 'settings.iconTooLarge')
    return
  }
  clearPendingIconPreview()
  pendingIconFile.value = file
  pendingRemoveCustomIcon.value = false
  if (typeof URL !== 'undefined' && URL.createObjectURL) {
    pendingIconPreviewUrl.value = URL.createObjectURL(file)
  }
}

function handleRemoveCustomIcon() {
  if (!props.profile || disabled.value) return
  iconError.value = null
  if (pendingIconFile.value) {
    clearPendingIconPreview()
    return
  }
  if (savedCustomIcon.value || form.icon.startsWith('custom:')) {
    pendingRemoveCustomIcon.value = true
    form.icon = ''
  }
}

async function confirmDelete() {
  if (!props.profile || disabled.value) return
  busy.value = true
  try {
    await deleteProfile(props.profile.name)
    deleteOpen.value = false
    pushToast(`${props.profile.name} · ${t('common.delete')}`, 'ok')
    emit('deleted')
  } catch (err) {
    pushToast(translateApiError(err, t, 'overview.actionFailed').message, 'error')
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <div v-if="profile" class="k-workspace-scroll">
    <div v-if="blockedReason" class="k-alert k-alert--info k-settings-status" role="status">{{ blockedReason }}</div>
    <div class="k-settings-layout">
      <section class="k-card">
        <header class="k-card-header">
          <span class="k-row k-row--sm">
            <UiIcon name="folder-cog" :size="16" class="k-muted" />
            <strong>{{ t('settings.foldersTitle') }}</strong>
          </span>
          <button
            type="button"
            class="k-btn k-btn--compact"
            :disabled="disabled"
            @click="runConnectionTest"
          >
            <UiIcon name="plug-zap" :size="16" />
            {{ testing ? t('settings.testing') : t('settings.testConnection') }}
          </button>
        </header>

        <form class="k-card-body k-stack" @submit.prevent="saveSettings(false)">
          <ErrorBanner v-if="error" :error="error" fallback-key="errors.configFailure" />
          <div v-if="testStale" class="k-alert k-alert--warn k-text-sm" role="status">
            {{ t('settings.testStale') }}
          </div>
          <div v-else-if="testResult?.ok" class="k-alert k-alert--ok" role="status">
            {{ testResult.text }}
          </div>
          <ErrorBanner v-else-if="testResult && !testResult.ok" :error="testResult.error || testResult.text" fallback-key="errors.backendUnavailable" />

          <div class="k-grid-2">
            <div class="k-field">
              <label for="settings-local" class="k-field-label k-row k-row--sm"><UiIcon name="folder" :size="15" class="k-muted" /><span>{{ t('wizard.localDir') }}</span></label>
              <input
                id="settings-local"
                v-model="form.local_dir"
                class="k-input k-mono"
                :class="{ 'k-input--invalid': Boolean(fieldErrors.local_dir) }"
                :aria-invalid="Boolean(fieldErrors.local_dir) || undefined"
                required
              />
              <span v-if="fieldErrors.local_dir" class="k-field-error" role="alert">{{ fieldErrors.local_dir }}</span>
            </div>
            <div class="k-field">
              <label for="settings-remote" class="k-field-label k-row k-row--sm"><UiIcon name="cloud" :size="15" class="k-muted" /><span>{{ t('wizard.remoteDir') }}</span></label>
              <input
                id="settings-remote"
                v-model="form.remote_dir"
                class="k-input k-mono"
                :class="{ 'k-input--invalid': Boolean(fieldErrors.remote_dir) }"
                :aria-invalid="Boolean(fieldErrors.remote_dir) || undefined"
                required
              />
              <span v-if="fieldErrors.remote_dir" class="k-field-error" role="alert">{{ fieldErrors.remote_dir }}</span>
              <div v-if="remotes.length > 0" class="k-row k-row--wrap">
                <span class="k-field-hint">rclone:</span>
                <button
                  v-for="r in remotes"
                  :key="r"
                  type="button"
                  class="k-btn k-btn--ghost k-btn--compact"
                  @click="form.remote_dir = `${r.endsWith(':') ? r : `${r}:`}kasumi/${profile.name}`"
                >
                  {{ r }}
                </button>
              </div>
            </div>
          </div>

          <div class="k-grid-2 k-settings-schedule">
            <div class="k-stack--sm">
              <label class="k-row">
                <input v-model="form.watch_enabled" type="checkbox" />
                <span>{{ t('settings.watch') }}</span>
              </label>
              <label class="k-row">
                <input v-model="form.paused" type="checkbox" />
                <span>{{ t('status.paused') }}</span>
              </label>
            </div>
            <label class="k-field">
              <span class="k-field-label k-row k-row--sm"><UiIcon name="timer" :size="15" class="k-muted" /><span>{{ t('settings.interval') }}</span></span>
              <input
                v-model.number="form.sync_interval_seconds"
                type="number"
                min="0"
                max="86400"
                class="k-input"
                :class="{ 'k-input--invalid': Boolean(fieldErrors.sync_interval_seconds) }"
                :aria-invalid="Boolean(fieldErrors.sync_interval_seconds) || undefined"
              />
              <span v-if="fieldErrors.sync_interval_seconds" class="k-field-error" role="alert">{{ fieldErrors.sync_interval_seconds }}</span>
              <span v-else class="k-field-hint">{{ t('settings.intervalHint') }}</span>
            </label>
          </div>

          <details class="k-disclosure">
            <summary>
              <UiIcon name="gauge" :size="15" class="k-muted" />
              <span>{{ t('settings.advancedSync') }}</span>
            </summary>
            <div class="k-disclosure-body k-grid-2">
              <div class="k-field">
                <label for="settings-bandwidth" class="k-field-label">{{ t('settings.bandwidth') }}</label>
                <input
                  id="settings-bandwidth"
                  v-model="form.bandwidth_limit"
                  class="k-input k-mono"
                  :class="{ 'k-input--invalid': Boolean(fieldErrors.bandwidth_limit) }"
                  :placeholder="t('settings.unlimited')"
                />
                <span v-if="fieldErrors.bandwidth_limit" class="k-field-error" role="alert">{{ fieldErrors.bandwidth_limit }}</span>
              </div>
              <div class="k-field">
                <label for="settings-depth" class="k-field-label">{{ t('settings.depth') }}</label>
                <input
                  id="settings-depth"
                  v-model.number="form.min_history_depth"
                  type="number"
                  min="1"
                  max="4096"
                  class="k-input"
                />
              </div>
              <div class="k-field">
                <label for="settings-age" class="k-field-label">{{ t('settings.age') }}</label>
                <input
                  id="settings-age"
                  v-model.number="form.min_history_age_hours"
                  type="number"
                  min="1"
                  max="8760"
                  class="k-input"
                />
              </div>
              <div class="k-field">
                <label for="settings-concurrency" class="k-field-label">{{ t('settings.concurrency') }}</label>
                <input
                  id="settings-concurrency"
                  v-model="form.transfer_concurrency"
                  type="number"
                  min="1"
                  max="16"
                  class="k-input"
                  :class="{ 'k-input--invalid': Boolean(fieldErrors.concurrency) }"
                  :placeholder="t('settings.defaultValue')"
                />
                <span v-if="fieldErrors.concurrency" class="k-field-error" role="alert">{{ fieldErrors.concurrency }}</span>
              </div>
              <div class="k-field">
                <label for="settings-rcloneConfig" class="k-field-label">{{ t('settings.rcloneConfig') }}</label>
                <input
                  id="settings-rcloneConfig"
                  v-model="form.rclone_config"
                  class="k-input k-mono"
                  :class="{ 'k-input--invalid': Boolean(fieldErrors.rclone_config) }"
                  :placeholder="t('settings.defaultValue')"
                />
                <span v-if="fieldErrors.rclone_config" class="k-field-error" role="alert">{{ fieldErrors.rclone_config }}</span>
              </div>
              <label class="k-row k-text-sm">
                <input v-model="form.allow_empty_local" type="checkbox" />
                <span>{{ t('settings.emptyLocal') }}</span>
              </label>
            </div>
          </details>

          <div class="k-field">
            <label for="settings-icon" class="k-field-label k-row k-row--sm"><UiIcon name="image" :size="15" class="k-muted" /><span>{{ t('settings.iconLabel') }}</span></label>
            <div class="k-row k-row--wrap">
              <button
                type="button"
                class="k-icon-preview-btn"
                :disabled="disabled"
                :title="t('settings.iconBrowseGallery')"
                @click="iconPickerOpen = true"
              >
                <VaultIcon
                  :profile="profile.name"
                  :icon="form.icon"
                  :preview-url="pendingIconPreviewUrl"
                  preview-auto
                  size="md"
                />
              </button>
              <select id="settings-icon" :value="form.icon" class="k-input k-icon-select" @change="onIconSelectChange">
                <option v-if="customOptionValue && !pendingRemoveCustomIcon" :value="customOptionValue">
                  {{ t('settings.iconCustom') }}
                </option>
                <option v-for="opt in iconOptions" :key="opt.value || 'auto'" :value="opt.value">
                  {{ opt.key ? t(opt.key) : opt.label }}
                </option>
                <option value="__browse__">{{ t('settings.iconBrowseGallery') }}</option>
              </select>
              <button type="button" class="k-btn k-btn--compact" :disabled="disabled" @click="iconPickerOpen = true">
                <UiIcon name="layout-grid" :size="16" />
                {{ t('settings.iconBrowseGallery') }}
              </button>
              <input
                ref="iconFileInput"
                type="file"
                :aria-label="t('settings.iconChooseFile')"
                accept="image/png,image/x-icon,image/vnd.microsoft.icon,image/webp,image/jpeg,image/bmp,image/svg+xml,.png,.ico,.webp,.jpg,.jpeg,.bmp,.svg"
                class="k-sr-only"
                @change="handleIconFile"
              />
              <button type="button" class="k-btn k-btn--compact" :disabled="disabled" @click="openIconPicker">
                <UiIcon name="upload" :size="16" />
                {{ t('settings.iconChooseFile') }}
              </button>
              <button
                v-if="isCustomIcon"
                type="button"
                class="k-btn k-btn--compact"
                :disabled="disabled"
                @click="handleRemoveCustomIcon"
              >
                <UiIcon name="trash-2" :size="16" />
                {{ t('settings.iconRemoveCustom') }}
              </button>
            </div>
            <ErrorBanner v-if="iconError" :error="iconError" fallback-key="settings.iconInvalid" compact />
            <span class="k-field-hint">{{ t('settings.iconHint') }}</span>
          </div>

          <div class="k-row k-row--wrap">
            <button type="submit" class="k-btn k-btn--primary" :disabled="disabled">
              <UiIcon name="save" :size="16" />
              {{ t('common.save') }}
            </button>
            <button
              v-if="isDirty"
              type="button"
              class="k-btn"
              :disabled="busy"
              @click="resetFormFromProfile"
            >
              <UiIcon name="rotate-ccw" :size="16" />
              {{ t('settings.discardChanges') }}
            </button>
            <StatusBadge v-if="isDirty" state="warning" :label="t('settings.unsavedChanges')" />
            <span class="k-field-hint">{{ t('settings.verifyBeforeSaveNote') }}</span>
          </div>
        </form>
      </section>

      <aside class="k-stack">
        <details class="k-disclosure">
          <summary>
            <span class="k-row k-row--sm">
              <UiIcon name="shield-check" :size="16" class="k-muted" />
              <span>{{ t('settings.securityTitle') }}</span>
            </span>
          </summary>
          <div class="k-card-body k-row k-row--wrap">
            <button
              v-if="isLocked"
              type="button"
              class="k-btn k-btn--primary k-btn--compact"
              @click="emit('open-unlock')"
            >
              <UiIcon name="lock-keyhole" :size="16" />
              {{ t('profile.unlock') }}
            </button>
            <button
              v-else-if="isMemoryMode"
              type="button"
              class="k-btn k-btn--compact"
              :disabled="disabled"
              @click="handleLock"
            >
              <UiIcon name="lock-keyhole" :size="16" />
              {{ t('profile.lock') }}
            </button>
            <button type="button" class="k-btn k-btn--compact" :disabled="disabled" @click="storageModalOpen = true">
              <UiIcon name="database" :size="16" />
              {{ t('settings.storageChange') }}
            </button>
            <button type="button" class="k-btn k-btn--compact" :disabled="disabled" @click="keyModalOpen = true">
              <UiIcon name="key-round" :size="16" />
              {{ t('settings.updateKey') }}
            </button>
          </div>
        </details>

        <details class="k-disclosure">
          <summary>
            <span class="k-row k-row--sm">
              <UiIcon name="wrench" :size="16" class="k-muted" />
              <span>{{ t('settings.manageTitle') }}</span>
            </span>
          </summary>
          <div class="k-card-body k-row k-row--wrap">
            <button
              type="button"
              class="k-btn k-btn--compact"
              :disabled="disabled"
              @click="cloneRenameModal = { open: true, mode: 'clone' }"
            >
              <UiIcon name="copy" :size="16" />
              {{ t('settings.clone') }}
            </button>
            <button
              type="button"
              class="k-btn k-btn--compact"
              :disabled="disabled"
              @click="cloneRenameModal = { open: true, mode: 'rename' }"
            >
              <UiIcon name="pencil" :size="16" />
              {{ t('settings.rename') }}
            </button>
            <button type="button" class="k-btn k-btn--danger k-btn--compact" :disabled="disabled" @click="deleteOpen = true">
              <UiIcon name="trash-2" :size="16" />
              {{ t('settings.delete') }}
            </button>
          </div>
        </details>
      </aside>

      <ProfileStorageModal
        :open="storageModalOpen"
        :profile="profile"
        :blocked-reason="blockedReason"
        @close="storageModalOpen = false"
        @saved="emit('refresh')"
      />
      <ProfileKeyModal
        :open="keyModalOpen"
        :profile="profile"
        :blocked-reason="blockedReason"
        @close="keyModalOpen = false"
        @saved="emit('refresh')"
      />
      <ProfileCloneRenameModal
        :open="cloneRenameModal.open"
        :mode="cloneRenameModal.mode"
        :profile="profile"
        :blocked-reason="blockedReason"
        @close="cloneRenameModal = { open: false, mode: 'clone' }"
        @cloned="(dest) => emit('cloned', dest)"
        @renamed="(next) => emit('renamed', next)"
      />
      <ConfirmModal
        :open="deleteOpen"
        :title="t('settings.deleteTitle', { name: profile.name })"
        :message="t('settings.deleteBody')"
        :confirm-label="t('common.delete')"
        danger
        :busy="busy"
        :blocked-reason="blockedReason"
        @close="deleteOpen = false"
        @confirm="confirmDelete"
      />
      <ConfirmModal
        :open="localDirConfirmOpen"
        :title="t('settings.localDirChangeTitle')"
        :message="t('settings.localDirChangeBody')"
        :confirm-label="t('settings.localDirChangeConfirm')"
        danger
        :busy="busy"
        :blocked-reason="blockedReason"
        @close="localDirConfirmOpen = false"
        @confirm="() => { localDirConfirmOpen = false; saveSettings(true) }"
      />
      <VaultIconPickerModal
        :open="iconPickerOpen"
        :model-value="form.icon"
        @close="iconPickerOpen = false"
        @select="(val) => { form.icon = val }"
      />
    </div>
  </div>
</template>

<style scoped>
.k-settings-status { margin-bottom: 12px; }
.k-icon-preview-btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  padding: 5px;
  border: 1px solid var(--k-border-subtle);
  border-radius: var(--k-radius-xs);
  background: var(--k-input-bg);
  cursor: pointer;
}
.k-icon-preview-btn:hover:not(:disabled) {
  background: var(--k-hover);
  border-color: var(--k-border);
}
.k-icon-select { flex: 1 1 200px; min-width: 0; }
.k-sr-only { position: absolute; width: 1px; height: 1px; overflow: hidden; clip: rect(0 0 0 0); white-space: nowrap; }
.k-input--invalid { border-color: var(--k-error); }
.k-field-error { font-size: 12px; color: var(--k-error); }
</style>
