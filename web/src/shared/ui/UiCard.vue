<script setup>
import UiIcon from './UiIcon.vue'

defineProps({
  title: { type: String, default: '' },
  subtitle: { type: String, default: '' },
  icon: { type: String, default: '' },
  compact: { type: Boolean, default: false },
})
</script>

<template>
  <section class="k-card">
    <header v-if="title || $slots['header-actions'] || $slots.header" class="k-card-header">
      <slot name="header">
        <div class="k-row k-row--sm k-min-w-0">
          <UiIcon v-if="icon" :name="icon" :size="16" class="k-card-ico" />
          <div class="k-min-w-0">
            <h3 v-if="title" class="k-ui-card-title">{{ title }}</h3>
            <p v-if="subtitle" class="k-ui-card-sub">{{ subtitle }}</p>
          </div>
        </div>
      </slot>
      <div v-if="$slots['header-actions']" class="k-row k-row--sm">
        <slot name="header-actions" />
      </div>
    </header>
    <div class="k-card-body" :class="{ 'k-card-body--compact': compact }">
      <slot />
    </div>
  </section>
</template>

<style scoped>
.k-card-ico {
  color: var(--k-lavender);
}

.k-ui-card-title {
  margin: 0;
  font-size: var(--k-font-base);
  font-weight: 620;
}

.k-ui-card-sub {
  margin: 2px 0 0;
  font-size: var(--k-font-xs);
  color: var(--k-text-muted);
}
</style>
