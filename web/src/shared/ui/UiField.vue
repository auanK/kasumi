<script setup>
import UiIcon from './UiIcon.vue'

defineProps({
  label: { type: String, default: '' },
  forId: { type: String, default: '' },
  hint: { type: String, default: '' },
  error: { type: String, default: '' },
  icon: { type: String, default: '' },
  required: { type: Boolean, default: false },
})
</script>

<template>
  <div class="k-field" :class="{ 'k-field--invalid': Boolean(error) }">
    <label v-if="label" :for="forId || undefined" class="k-field-label k-row k-row--sm">
      <UiIcon v-if="icon" :name="icon" :size="16" class="k-muted" />
      <span>{{ label }}</span>
      <span v-if="required" class="k-field-req" aria-hidden="true">*</span>
    </label>
    <slot />
    <div v-if="error" class="k-field-error" role="alert">
      <UiIcon name="circle-x" :size="16" />
      <span>{{ error }}</span>
    </div>
    <span v-else-if="hint" class="k-field-hint">{{ hint }}</span>
  </div>
</template>

<style scoped>
.k-field-req {
  color: var(--k-error);
}

.k-field--invalid :deep(.k-input),
.k-field--invalid :deep(.k-select),
.k-field--invalid :deep(.k-textarea) {
  border-color: var(--k-error);
}

.k-field-error {
  display: flex;
  align-items: flex-start;
  gap: var(--k-space-1);
  font-size: var(--k-font-xs);
  color: var(--k-error);
}
</style>
