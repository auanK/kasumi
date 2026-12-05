<script setup>
import { computed } from 'vue'
import UiIcon from './UiIcon.vue'
import { useI18n } from '../i18n/index.js'
import { translateApiError } from '../lib/errors.js'

const props = defineProps({
  error: { type: [String, Object, Error], default: null },
  fallbackKey: { type: String, default: 'errors.generic' },
  compact: { type: Boolean, default: false },
})

const { t } = useI18n()

const resolved = computed(() => {
  if (!props.error) return null
  if (typeof props.error === 'object' && !(props.error instanceof Error) && 'message' in props.error && 'technical' in props.error) {
    return props.error
  }
  return translateApiError(props.error, t, props.fallbackKey)
})
</script>

<template>
  <div
    v-if="resolved"
    class="k-alert k-error-banner"
    :class="[resolved.isCancelled ? 'k-alert--info' : 'k-alert--error', { 'k-error-banner--compact': compact }]"
    role="alert"
  >
    <div class="k-error-banner-main k-row k-row--sm">
      <UiIcon :name="resolved.isCancelled ? 'info' : 'circle-x'" :size="16" />
      <span>{{ resolved.message }}</span>
    </div>
    <div v-if="resolved.hint" class="k-error-banner-hint">{{ resolved.hint }}</div>
    <details v-if="resolved.technical" class="k-error-banner-details">
      <summary>{{ t('errors.technicalDetails') }}</summary>
      <pre class="k-error-banner-tech k-mono">{{ resolved.technical }}</pre>
    </details>
  </div>
</template>

<style scoped>
.k-error-banner {
  display: flex;
  flex-direction: column;
  gap: 4px;
}

.k-error-banner--compact {
  padding: 7px 10px;
  font-size: 12.5px;
}

.k-error-banner-main {
  font-weight: 500;
}

.k-error-banner-hint {
  font-size: 12.5px;
  color: var(--k-text-muted);
}

.k-error-banner-details {
  margin-top: 2px;
}

.k-error-banner-details > summary {
  cursor: pointer;
  font-size: 11.5px;
  color: var(--k-text-muted);
  user-select: none;
}

.k-error-banner-details > summary:hover {
  color: var(--k-text);
}

.k-error-banner-tech {
  margin: 6px 0 0;
  padding: 8px;
  border-radius: var(--k-radius-xs);
  background: var(--k-input-bg);
  color: var(--k-text-muted);
  font-size: 11.5px;
  white-space: pre-wrap;
  word-break: break-word;
}
</style>
