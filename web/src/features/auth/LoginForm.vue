<script setup>
import { onMounted, onUnmounted, ref } from 'vue'
import AuthShell from './AuthShell.vue'
import ErrorBanner from '../../shared/ui/ErrorBanner.vue'
import PasswordField from '../../shared/ui/PasswordField.vue'
import UiIcon from '../../shared/ui/UiIcon.vue'
import { useAuth } from '../../entities/session/useAuth.js'
import { useI18n } from '../../shared/i18n/index.js'
import { translateApiError } from '../../shared/lib/errors.js'

const { t } = useI18n()

const emit = defineEmits(['authenticated'])
const { auth, login } = useAuth()

const username = ref(auth.username)
const password = ref('')
const busy = ref(false)
const error = ref('')
const userInput = ref(null)

onMounted(() => {
  if (username.value.trim()) {
    document.getElementById('login-password')?.focus()
  } else {
    userInput.value?.focus()
  }
})

onUnmounted(() => {
  password.value = ''
})

async function onSubmit() {
  if (!password.value) return
  error.value = ''
  busy.value = true
  try {
    await login(password.value, username.value)
    password.value = ''
    emit('authenticated')
  } catch (err) {
    if (err?.status === 401) {
      error.value = { message: t('auth.invalidCredentials'), hint: '', technical: '', isCancelled: false }
    } else {
      error.value = translateApiError(err, t, 'auth.invalidCredentials')
    }
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <AuthShell :title="t('auth.loginTitle')" :subtitle="t('auth.loginHint')">
    <form class="k-stack" @submit.prevent="onSubmit">
      <ErrorBanner v-if="error" :error="error" fallback-key="auth.invalidCredentials" compact />

      <div class="k-field">
        <label for="login-user" class="k-field-label">{{ t('auth.username') }}</label>
        <input
          id="login-user"
          ref="userInput"
          v-model="username"
          class="k-input"
          autocomplete="username"
          required
          :disabled="busy"
        />
      </div>

      <PasswordField
        id="login-password"
        v-model="password"
        :label="t('auth.password')"
        autocomplete="current-password"
        required
        :disabled="busy"
      />

      <button type="submit" class="k-btn k-btn--primary k-btn--block k-auth-submit" :disabled="busy">
        <UiIcon name="key-round" :size="16" />
        {{ busy ? t('common.loading') : t('auth.signIn') }}
      </button>
    </form>
  </AuthShell>
</template>

<style scoped>
.k-auth-submit {
  margin-top: 4px;
}
</style>
