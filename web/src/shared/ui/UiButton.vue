<script setup>
import UiIcon from './UiIcon.vue'

defineProps({
  variant: { type: String, default: 'secondary' }, // secondary | primary | ghost | danger
  size: { type: String, default: 'md' }, // md | sm
  type: { type: String, default: 'button' },
  icon: { type: String, default: '' },
  iconRight: { type: String, default: '' },
  loading: { type: Boolean, default: false },
  disabled: { type: Boolean, default: false },
  block: { type: Boolean, default: false },
  iconOnly: { type: Boolean, default: false },
  title: { type: String, default: '' },
  ariaLabel: { type: String, default: '' },
})
</script>

<template>
  <button
    :type="type"
    class="k-btn"
    :class="[
      variant !== 'secondary' ? `k-btn--${variant}` : '',
      size === 'sm' ? 'k-btn--compact' : '',
      { 'k-btn--block': block, 'k-btn--icon-only': iconOnly },
    ]"
    :disabled="disabled || loading"
    :aria-busy="loading || undefined"
    :aria-label="ariaLabel || undefined"
    :title="title || undefined"
  >
    <span v-if="loading" class="k-spinner" aria-hidden="true" />
    <UiIcon v-else-if="icon" :name="icon" :size="16" />
    <slot />
    <UiIcon v-if="iconRight && !loading" :name="iconRight" :size="16" />
  </button>
</template>

<style scoped>
.k-btn--icon-only {
  padding-inline: var(--k-space-2);
}
</style>
