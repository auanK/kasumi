<script setup>
import UiIcon from './UiIcon.vue'
import { useToasts } from './useToasts.js'
import { t } from '../i18n/index.js'

const { toasts, dismissToast } = useToasts()

function toastIcon(kind) {
  if (kind === 'ok') return 'circle-check'
  if (kind === 'error') return 'circle-x'
  if (kind === 'warn') return 'triangle-alert'
  return 'info'
}
</script>

<template>
  <div class="k-toast-stack" aria-live="polite">
    <div
      v-for="item in toasts"
      :key="item.id"
      class="k-toast"
      :class="`k-alert k-alert--${item.kind}`"
    >
      <span class="k-row k-row--sm k-min-w-0">
        <UiIcon :name="toastIcon(item.kind)" :size="16" />
        <span class="k-toast-msg">{{ item.message }}</span>
      </span>
      <button
        type="button"
        class="k-btn k-btn--ghost k-btn--compact k-close-btn"
        :aria-label="t('common.close')"
        @click="dismissToast(item.id)"
      >
        <UiIcon name="x" :size="16" />
      </button>
    </div>
  </div>
</template>

<style scoped>
.k-toast-stack {
  position: fixed;
  right: var(--k-space-4);
  bottom: var(--k-space-4);
  z-index: 1200;
  display: flex;
  flex-direction: column;
  gap: var(--k-space-2);
  max-width: 380px;
}

.k-toast {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: var(--k-space-3);
  box-shadow: var(--k-shadow-md);
}

.k-toast-msg {
  word-break: break-word;
}
</style>
