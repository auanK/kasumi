<script setup>
import { computed, ref, watch } from 'vue'
import BaseModal from '../../shared/ui/BaseModal.vue'
import ErrorBanner from '../../shared/ui/ErrorBanner.vue'
import { cloneProfile, renameProfile } from '../../entities/profile/profiles.js'
import { useProfiles } from '../../entities/profile/useProfiles.js'
import { pushToast } from '../../shared/ui/useToasts.js'
import { useI18n } from '../../shared/i18n/index.js'
import { translateApiError } from '../../shared/lib/errors.js'

const { t } = useI18n()
const { profiles } = useProfiles()

const props = defineProps({
  open: { type: Boolean, default: false },
  mode: { type: String, default: 'clone' }, // clone | rename
  profile: { type: Object, default: null },
  blockedReason: { type: String, default: '' },
})

const emit = defineEmits(['close', 'cloned', 'renamed'])
const targetName = ref('')
const localDir = ref('')
const remoteDir = ref('')
const localEdited = ref(false)
const remoteEdited = ref(false)
const busy = ref(false)
const error = ref(null)

function deriveClonePath(basePath, sourceName, destName) {
  if (!basePath) return ''
  const trimmed = basePath.replace(/[\\/]+$/, '')
  const sep = trimmed.includes('\\') && !trimmed.includes('/') ? '\\' : '/'
  const idx = trimmed.lastIndexOf(sep)
  const parent = idx >= 0 ? trimmed.slice(0, idx) : ''
  const leaf = idx >= 0 ? trimmed.slice(idx + 1) : trimmed
  const nextLeaf = sourceName && leaf === sourceName ? destName : `${leaf || destName}-copy`
  return parent ? `${parent}${sep}${nextLeaf}` : nextLeaf
}

function normalizeComparePath(value) {
  return String(value || '')
    .trim()
    .replaceAll('\\', '/')
    .replace(/\/+$/, '')
    .toLowerCase()
}

function pathsOverlap(a, b) {
  const na = normalizeComparePath(a)
  const nb = normalizeComparePath(b)
  if (!na || !nb) return false
  return na === nb || na.startsWith(`${nb}/`) || nb.startsWith(`${na}/`)
}

const localOverlapError = computed(() => {
  if (props.mode !== 'clone' || !localDir.value.trim()) return ''
  const allProfiles = [...(profiles.value || []), ...(props.profile ? [props.profile] : [])]
  for (const p of allProfiles) {
    if (p?.local_dir && pathsOverlap(localDir.value, p.local_dir)) {
      return t('settings.cloneLocalOverlap')
    }
  }
  return ''
})

watch(
  () => props.open,
  (open) => {
    if (open && props.profile) {
      const initialName = props.mode === 'clone' ? `${props.profile.name}-copy` : props.profile.name
      targetName.value = initialName
      localEdited.value = false
      remoteEdited.value = false
      localDir.value = deriveClonePath(props.profile.local_dir || '', props.profile.name, initialName)
      remoteDir.value = props.profile.remote_dir || ''
      error.value = null
    }
  },
  { immediate: true }
)

watch(targetName, (nextName) => {
  if (!props.open || props.mode !== 'clone' || !props.profile) return
  if (!localEdited.value) {
    localDir.value = deriveClonePath(props.profile.local_dir || '', props.profile.name, nextName.trim() || `${props.profile.name}-copy`)
  }
})

async function onSubmit() {
  if (!props.profile || busy.value || props.blockedReason) return
  const dest = targetName.value.trim()
  if (!dest) return
  if (props.mode === 'clone' && localOverlapError.value) {
    error.value = { message: localOverlapError.value, hint: '', technical: '', isCancelled: false }
    return
  }
  busy.value = true
  error.value = null
  try {
    if (props.mode === 'clone') {
      await cloneProfile(props.profile.name, dest, {
        local_dir: localDir.value.trim(),
        remote_dir: remoteDir.value.trim() || undefined,
      })
      pushToast(`${props.profile.name} → ${dest} (${t('status.paused')})`, 'ok')
      emit('cloned', dest)
    } else {
      await renameProfile(props.profile.name, dest)
      pushToast(`${props.profile.name} → ${dest}`, 'ok')
      emit('renamed', dest)
    }
    emit('close')
  } catch (err) {
    error.value = translateApiError(err, t, 'overview.actionFailed')
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <BaseModal
    :open="open"
    :title="profile ? t(mode === 'clone' ? 'settings.cloneTitle' : 'settings.renameTitle', { name: profile.name }) : t(mode === 'clone' ? 'settings.cloneAction' : 'settings.renameAction')"
    @close="emit('close')"
  >
    <form id="settings-clone-rename-form" class="k-stack" @submit.prevent="onSubmit">
      <div v-if="mode === 'clone'" class="k-alert k-alert--info k-text-sm">
        {{ t('settings.clonePathsHint') }}
      </div>
      <ErrorBanner v-if="error" :error="error" fallback-key="overview.actionFailed" />
      <div v-if="blockedReason" class="k-alert k-alert--info" role="status">{{ blockedReason }}</div>

      <div class="k-field">
        <label for="clone-target-name" class="k-field-label">{{ t('settings.targetName') }}</label>
        <input id="clone-target-name" v-model="targetName" class="k-input" required :disabled="busy" />
      </div>

      <template v-if="mode === 'clone'">
        <div class="k-field">
          <label for="clone-local-dir" class="k-field-label">{{ t('settings.cloneLocalDir') }}</label>
          <input
            id="clone-local-dir"
            v-model="localDir"
            class="k-input k-mono"
            required
            :disabled="busy"
            @input="localEdited = true"
          />
          <span v-if="localOverlapError" class="k-field-error" role="alert">{{ localOverlapError }}</span>
        </div>

        <div class="k-field">
          <label for="clone-remote-dir" class="k-field-label">{{ t('settings.cloneRemoteDir') }}</label>
          <input
            id="clone-remote-dir"
            v-model="remoteDir"
            class="k-input k-mono"
            :disabled="busy"
            @input="remoteEdited = true"
          />
        </div>
      </template>
    </form>

    <template #footer>
      <button type="button" class="k-btn" :disabled="busy" @click="emit('close')">
        {{ t('common.cancel') }}
      </button>
      <button
        type="submit"
        form="settings-clone-rename-form"
        class="k-btn k-btn--primary"
        :disabled="busy || Boolean(blockedReason) || !targetName.trim() || Boolean(localOverlapError)"
      >
        {{ busy ? t('common.loading') : t('common.confirm') }}
      </button>
    </template>
  </BaseModal>
</template>

<style scoped>
.k-field-error { font-size: 12px; color: var(--k-error); }
</style>
