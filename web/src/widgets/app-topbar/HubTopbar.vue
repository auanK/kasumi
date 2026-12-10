<script setup>
import { ref } from 'vue'
import { useRouter } from 'vue-router'
import ChangePasswordModal from '../../features/auth/ChangePasswordModal.vue'
import DropdownMenu from '../../shared/ui/DropdownMenu.vue'
import StatusBadge from '../../shared/ui/StatusBadge.vue'
import UiButton from '../../shared/ui/UiButton.vue'
import UiIcon from '../../shared/ui/UiIcon.vue'
import { pushToast } from '../../shared/ui/useToasts.js'
import { useAuth } from '../../entities/session/useAuth.js'
import { useDaemonStream } from '../../entities/daemon/useDaemonStream.js'
import { useTheme } from '../../shared/preferences/useTheme.js'
import { locale, setLocale, t } from '../../shared/i18n/index.js'

const emit = defineEmits(['open-system'])
const router = useRouter()
const { logout } = useAuth()
const stream = useDaemonStream()
const { theme, toggleTheme } = useTheme()
const passwordOpen = ref(false)

async function handleSignOut() {
  try {
    await logout()
  } catch {
    pushToast(t('account.signOutFailed'), 'error')
    return
  }
  stream.stopDaemonStream(true)
  router.replace({ name: 'login' })
}

function toggleLocale() {
  setLocale(locale.value === 'en' ? 'pt-BR' : 'en')
}
</script>

<template>
  <header class="k-topbar">
    <div class="k-topbar-left">
      <RouterLink :to="{ name: 'hub' }" class="k-wordmark">
        <UiIcon name="vault" :size="20" class="k-wordmark-ico" />
        <span>{{ t('app.name') }}</span>
      </RouterLink>
    </div>

    <div class="k-topbar-right">
      <button type="button" class="k-btn k-btn--ghost k-btn--compact k-topbar-status" @click="emit('open-system')">
        <StatusBadge
          :state="stream.streamState"
          :label="
            stream.streamState === 'connected'
              ? t('system.pillOnline')
              : stream.streamState === 'reconnecting'
                ? t('system.pillReconnecting')
                : t('system.pillOffline')
          "
        />
      </button>

      <UiButton
        variant="ghost"
        size="sm"
        icon-only
        :icon="theme === 'dark' ? 'sun' : 'moon'"
        :aria-label="t(theme === 'dark' ? 'theme.switchToLight' : 'theme.switchToDark')"
        :title="t(theme === 'dark' ? 'theme.switchToLight' : 'theme.switchToDark')"
        @click="toggleTheme"
      />

      <UiButton variant="ghost" size="sm" icon="languages" @click="toggleLocale">
        <span :lang="locale === 'en' ? 'pt-BR' : 'en'">{{ locale === 'en' ? 'Português' : 'English' }}</span>
      </UiButton>

      <DropdownMenu align="right">
        <template #trigger="{ toggle }">
          <UiButton size="sm" icon="user-round" icon-right="chevron-down" @click="toggle">
            {{ t('account.menu') }}
          </UiButton>
        </template>
        <button type="button" class="k-menu-item" @click="passwordOpen = true">
          <span class="k-row k-row--sm"><UiIcon name="key-round" :size="16" /><span>{{ t('account.changePassword') }}</span></span>
        </button>
        <div class="k-menu-divider" />
        <button type="button" class="k-menu-item k-menu-item--danger" @click="handleSignOut">
          <span class="k-row k-row--sm"><UiIcon name="log-out" :size="16" /><span>{{ t('account.signOut') }}</span></span>
        </button>
      </DropdownMenu>
    </div>

    <ChangePasswordModal
      :open="passwordOpen"
      @close="passwordOpen = false"
    />
  </header>
</template>
