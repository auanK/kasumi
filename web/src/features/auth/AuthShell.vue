<script setup>
import UiButton from '../../shared/ui/UiButton.vue'
import UiIcon from '../../shared/ui/UiIcon.vue'
import { useTheme } from '../../shared/preferences/useTheme.js'
import { locale, setLocale, t } from '../../shared/i18n/index.js'

defineProps({
  title: { type: String, required: true },
  subtitle: { type: String, default: '' },
})

const { theme, toggleTheme } = useTheme()

function toggleLocale() {
  setLocale(locale.value === 'en' ? 'pt-BR' : 'en')
}
</script>

<template>
  <div class="k-auth-shell">
    <header class="k-topbar">
      <div class="k-topbar-left">
        <span class="k-wordmark">
          <UiIcon name="vault" :size="20" class="k-wordmark-ico" />
          <span>{{ t('app.name') }}</span>
        </span>
      </div>
      <div class="k-topbar-right">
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
      </div>
    </header>
    <main class="k-auth-main">
      <section class="k-auth-card">
        <header class="k-auth-header">
          <h1 class="k-auth-title">{{ title }}</h1>
          <p v-if="subtitle" class="k-auth-sub">{{ subtitle }}</p>
        </header>
        <div class="k-auth-body">
          <slot />
        </div>
      </section>
    </main>
  </div>
</template>

<style scoped>
.k-auth-header {
  padding: 14px 18px;
  background: var(--k-surface-header);
  border-bottom: 1px solid var(--k-border-subtle);
}

.k-auth-body {
  padding: 18px;
}

.k-auth-title {
  margin: 0 0 4px;
  font-size: 17px;
  font-weight: 620;
}

.k-auth-sub {
  margin: 0;
  font-size: 13px;
  color: var(--k-text-muted);
  line-height: 1.5;
}
</style>
