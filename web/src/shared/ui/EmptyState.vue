<script setup>
import UiIcon from './UiIcon.vue'

defineProps({
  title: { type: String, required: true },
  description: { type: String, default: '' },
  icon: { type: String, default: 'folder-open' },
})
</script>

<template>
  <div class="k-empty k-card">
    <div class="k-empty-icon-wrap" aria-hidden="true">
      <UiIcon :name="icon" :size="24" />
    </div>
    <p class="k-empty-title">{{ title }}</p>
    <p v-if="description" class="k-empty-desc">{{ description }}</p>
    <div v-if="$slots.default" class="k-empty-actions">
      <slot />
    </div>
  </div>
</template>

<style scoped>
.k-empty {
  padding: var(--k-space-8) var(--k-space-6);
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  gap: var(--k-space-2);
}

.k-empty-icon-wrap {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 44px;
  height: 44px;
  margin-bottom: var(--k-space-1);
  border-radius: var(--k-radius-md);
  background: var(--k-surface-elevated);
  border: 1px solid var(--k-border);
  color: var(--k-lavender);
}

.k-empty-title {
  margin: 0;
  font-size: var(--k-font-md);
  font-weight: 600;
}

.k-empty-desc {
  margin: 0;
  color: var(--k-text-muted);
  max-width: 520px;
}

.k-empty-actions {
  margin-top: var(--k-space-2);
}
</style>
