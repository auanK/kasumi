<script setup>
import { ref, watch } from 'vue'
import BaseModal from '../../shared/ui/BaseModal.vue'
import ErrorBanner from '../../shared/ui/ErrorBanner.vue'
import { updateProfileStorage } from '../../entities/profile/profiles.js'
import { pushToast } from '../../shared/ui/useToasts.js'
import { useI18n } from '../../shared/i18n/index.js'
import { translateApiError } from '../../shared/lib/errors.js'

const { t } = useI18n()

const props = defineProps({
  open: { type: Boolean, default: false },
  profile: { type: Object, default: null },
  blockedReason: { type: String, default: '' },
})

const emit = defineEmits(['close', 'saved'])
const storage = ref('vault')
const busy = ref(false)
const error = ref('')

watch(
  () => props.open,
  (open) => {
    if (open && props.profile) {
      storage.value = props.profile.key_storage || 'vault'
      error.value = ''
    }
  }
)

async function onSubmit() {
  if (!props.profile || busy.value || props.blockedReason) return
  busy.value = true
  error.value = ''
  try {
    await updateProfileStorage(props.profile.name, storage.value)
    pushToast(t('settings.storageUpdatedToast', { storage: storage.value }), 'ok')
    emit('saved')
    emit('close')
  } catch (err) {
    error.value = translateApiError(err, t, 'errors.configFailure')
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <BaseModal
    :open="open"
    :title="`${t('settings.securityTitle')} · ${profile?.name || ''}`"
    @close="emit('close')"
  >
    <form id="settings-storage-form" class="k-stack" @submit.prevent="onSubmit">
      <ErrorBanner v-if="error" :error="error" fallback-key="errors.configFailure" compact />
      <div v-if="blockedReason" class="k-alert k-alert--info" role="status">{{ blockedReason }}</div>
      <div class="k-alert k-alert--warn k-text-sm">
        {{ t('settings.storageSwitchWarning') }}
      </div>
      <div class="k-field">
        <label for="profile-key-storage" class="k-field-label">{{ t('wizard.storageTitle') }}</label>
        <select id="profile-key-storage" v-model="storage" class="k-select" :disabled="busy">
          <option value="vault">{{ t('wizard.storageVault') }}</option>
          <option value="file">{{ t('wizard.storageFile') }}</option>
          <option value="memory">{{ t('wizard.storageMemory') }}</option>
        </select>
      </div>
    </form>

    <template #footer>
      <button type="button" class="k-btn" :disabled="busy" @click="emit('close')">
        {{ t('common.cancel') }}
      </button>
      <button
        type="submit"
        form="settings-storage-form"
        class="k-btn k-btn--primary"
        :disabled="busy || Boolean(blockedReason)"
      >
        {{ busy ? t('common.loading') : t('common.save') }}
      </button>
    </template>
  </BaseModal>
</template>
