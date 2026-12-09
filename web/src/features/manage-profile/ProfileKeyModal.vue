<script setup>
import { computed, onUnmounted, ref, watch } from 'vue'
import BaseModal from '../../shared/ui/BaseModal.vue'
import ErrorBanner from '../../shared/ui/ErrorBanner.vue'
import PasswordField from '../../shared/ui/PasswordField.vue'
import { updateProfileKey } from '../../entities/profile/profiles.js'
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
const mode = ref('password')
const password = ref('')
const confirmPassword = ref('')
const saltPassword = ref('')
const confirmSaltPassword = ref('')
const masterKey = ref('')
const replace = ref(false)
const busy = ref(false)
const error = ref('')

const utf8Length = (value) => new TextEncoder().encode(String(value || '')).length

const passwordMismatch = computed(() =>
  Boolean(confirmPassword.value && password.value !== confirmPassword.value)
)

const saltMismatch = computed(() =>
  Boolean(confirmSaltPassword.value && saltPassword.value !== confirmSaltPassword.value)
)

function validationBanner(key) {
  return { message: t(key), hint: '', technical: '', isCancelled: false }
}

function clearSecrets() {
  password.value = ''
  confirmPassword.value = ''
  saltPassword.value = ''
  confirmSaltPassword.value = ''
  masterKey.value = ''
}

onUnmounted(clearSecrets)

watch(
  () => props.open,
  (open) => {
    clearSecrets()
    if (open) {
      replace.value = false
      error.value = ''
    }
  }
)

async function onSubmit() {
  if (!props.profile || busy.value || props.blockedReason) return
  error.value = ''
  if (mode.value === 'password') {
    if (utf8Length(password.value) < 12) {
      error.value = validationBanner('wizard.vaultPasswordTooShort')
      return
    }
    if (password.value !== confirmPassword.value) {
      error.value = validationBanner('wizard.vaultPasswordMismatch')
      return
    }
    if (utf8Length(saltPassword.value) < 16) {
      error.value = validationBanner('wizard.saltPasswordTooShort')
      return
    }
    if (saltPassword.value !== confirmSaltPassword.value) {
      error.value = validationBanner('wizard.saltPasswordMismatch')
      return
    }
  }
  busy.value = true
  try {
    const payload =
      mode.value === 'master_key'
        ? { master_key: masterKey.value.trim(), replace: replace.value }
        : { password: password.value, salt_password: saltPassword.value, replace: replace.value }
    await updateProfileKey(props.profile.name, payload)
    clearSecrets()
    pushToast(t('settings.keySaved', { name: props.profile.name }), 'ok')
    emit('saved')
    emit('close')
  } catch (err) {
    error.value = translateApiError(err, t, 'errors.invalidCredentials')
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <BaseModal :open="open" :title="t('settings.updateKeyTitle', { name: profile?.name || '' })" @close="emit('close')">
    <form id="settings-key-form" class="k-stack" @submit.prevent="onSubmit">
      <ErrorBanner v-if="error" :error="error" fallback-key="errors.invalidCredentials" compact />
      <div v-if="blockedReason" class="k-alert k-alert--info" role="status">{{ blockedReason }}</div>

      <div class="k-row k-row--lg">
        <label class="k-row">
          <input v-model="mode" type="radio" value="password" />
          <span>{{ t('wizard.credPassword') }}</span>
        </label>
        <label class="k-row">
          <input v-model="mode" type="radio" value="master_key" />
          <span>{{ t('wizard.credMasterKey') }}</span>
        </label>
      </div>

      <div v-if="mode === 'password'" class="k-stack">
        <div class="k-grid-2">
          <PasswordField
            id="profile-key-password"
            v-model="password"
            :label="t('wizard.vaultPassword')"
            autocomplete="new-password"
            required
            :disabled="busy"
          />
          <PasswordField
            id="profile-key-password-confirm"
            v-model="confirmPassword"
            :label="t('wizard.confirmVaultPassword')"
            :error="passwordMismatch ? t('wizard.vaultPasswordMismatch') : ''"
            autocomplete="new-password"
            required
            :disabled="busy"
          />
        </div>
        <div class="k-grid-2">
          <PasswordField
            id="profile-key-salt"
            v-model="saltPassword"
            :label="t('wizard.saltPassword')"
            autocomplete="new-password"
            required
            :disabled="busy"
          />
          <PasswordField
            id="profile-key-salt-confirm"
            v-model="confirmSaltPassword"
            :label="t('wizard.confirmSaltPassword')"
            :error="saltMismatch ? t('wizard.saltPasswordMismatch') : ''"
            autocomplete="new-password"
            required
            :disabled="busy"
          />
        </div>
      </div>
      <PasswordField
        v-else
        v-model="masterKey"
        :label="t('wizard.credMasterKey')"
        autocomplete="off"
        required
        :disabled="busy"
      />

      <label class="k-row k-text-sm">
        <input v-model="replace" type="checkbox" />
        <span>{{ t('settings.replaceExistingKey') }}</span>
      </label>
    </form>

    <template #footer>
      <button type="button" class="k-btn" :disabled="busy" @click="emit('close')">
        {{ t('common.cancel') }}
      </button>
      <button type="submit" form="settings-key-form" class="k-btn k-btn--primary" :disabled="busy || Boolean(blockedReason)">
        {{ busy ? t('common.loading') : t('common.save') }}
      </button>
    </template>
  </BaseModal>
</template>
