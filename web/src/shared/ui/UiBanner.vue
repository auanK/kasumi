<script setup>
import { computed } from 'vue'
import UiIcon from './UiIcon.vue'

const props = defineProps({
  tone: { type: String, default: 'info' }, // info | ok | warn | error
  icon: { type: String, default: '' },
  title: { type: String, default: '' },
  role: { type: String, default: 'status' },
})

const iconName = computed(() => {
  if (props.icon) return props.icon
  if (props.tone === 'ok') return 'circle-check'
  if (props.tone === 'warn') return 'triangle-alert'
  if (props.tone === 'error') return 'circle-x'
  return 'info'
})
</script>

<template>
  <div class="k-alert k-ui-banner" :class="`k-alert--${tone}`" :role="role">
    <UiIcon :name="iconName" :size="16" class="k-ui-banner-ico" />
    <div class="k-ui-banner-body">
      <div v-if="title" class="k-ui-banner-title">{{ title }}</div>
      <slot />
    </div>
  </div>
</template>

<style scoped>
.k-ui-banner {
  display: flex;
  align-items: flex-start;
  gap: var(--k-space-2);
}

.k-ui-banner-ico {
  margin-top: 2px;
}

.k-ui-banner-body {
  flex: 1;
  min-width: 0;
}

.k-ui-banner-title {
  font-weight: 600;
}
</style>
