<script setup>
import { onUnmounted, ref } from 'vue'
import AuthShell from './AuthShell.vue'
import ErrorBanner from '../../shared/ui/ErrorBanner.vue'
import PasswordField from '../../shared/ui/PasswordField.vue'
import UiIcon from '../../shared/ui/UiIcon.vue'
import { useAuth } from '../../entities/session/useAuth.js'
import { pushToast } from '../../shared/ui/useToasts.js'
import { useI18n } from '../../shared/i18n/index.js'
import { translateApiError } from '../../shared/lib/errors.js'

const { t } = useI18n()

const emit = defineEmits(['configured'])
const { setupInitialPassword } = useAuth()

const bootstrapToken = ref('')
const username = ref('')
const password = ref('')
const confirmPassword = ref('')
const busy = ref(false)
const error = ref('')

function clearSecrets() {
  bootstrapToken.value = ''
  password.value = ''
  confirmPassword.value = ''
}

onUnmounted(clearSecrets)

async function onSubmit() {
  error.value = ''
  const wrapClientError = (message) => ({ message, hint: '', technical: '', isCancelled: false })
  if ([...password.value].length < 8) {
    error.value = wrapClientError(t('auth.passwordTooShort'))
    return
  }
  if (password.value !== confirmPassword.value) {
    error.value = wrapClientError(t('auth.passwordMismatch'))
    return
  }
  busy.value = true
  try {
    await setupInitialPassword(bootstrapToken.value, password.value, username.value)
    clearSecrets()
    pushToast(t('auth.completeSetup'), 'ok')
    emit('configured')
  } catch (err) {
    error.value = translateApiError(err, t, 'errors.generic')
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <AuthShell :title="t('auth.setupTitle')" :subtitle="t('auth.setupHint')">
    <form class="k-stack" @submit.prevent="onSubmit">
      <ErrorBanner v-if="error" :error="error" fallback-key="errors.generic" compact />

      <PasswordField
        id="setup-token"
        v-model="bootstrapToken"
        :label="t('auth.bootstrapToken')"
        autocomplete="off"
        required
        :disabled="busy"
      />

      <label class="k-field">
        <span class="k-field-label">{{ t('auth.username') }}</span>
        <input v-model="username" class="k-input" autocomplete="username" required
          maxlength="256" :disabled="busy" />
      </label>

      <PasswordField
        id="setup-pw"
        v-model="password"
        :label="t('auth.newPassword')"
        autocomplete="new-password"
        required
        :disabled="busy"
      />

      <PasswordField
        id="setup-pw-confirm"
        v-model="confirmPassword"
        :label="t('auth.confirmPassword')"
        autocomplete="new-password"
        required
        :disabled="busy"
      />

      <button
        type="submit"
        class="k-btn k-btn--primary k-btn--block"
        :disabled="busy || !bootstrapToken || !username.trim()"
      >
        <UiIcon name="check" :size="16" />
        {{ busy ? t('common.loading') : t('auth.completeSetup') }}
      </button>
    </form>
  </AuthShell>
</template>
