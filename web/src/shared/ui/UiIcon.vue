<script setup>
import { computed } from 'vue'
import { LUCIDE_ICONS, resolveIconSize } from '../icons/lucide.js'

const props = defineProps({
  name: { type: String, required: true },
  size: { type: [Number, String], default: 16 },
  strokeWidth: { type: Number, default: 1.75 },
  label: { type: String, default: '' },
  spin: { type: Boolean, default: false },
})

const iconComponent = computed(() => LUCIDE_ICONS[props.name] || LUCIDE_ICONS.file)
const pxSize = computed(() => resolveIconSize(props.size))
const accessible = computed(() => Boolean(props.label))
</script>

<template>
  <component
    :is="iconComponent"
    :size="pxSize"
    :stroke-width="strokeWidth"
    color="currentColor"
    class="k-icon"
    :class="{ 'k-icon--spin': spin }"
    :role="accessible ? 'img' : undefined"
    :aria-label="accessible ? label : undefined"
    :aria-hidden="accessible ? undefined : 'true'"
  />
</template>

<style scoped>
.k-icon {
  display: inline-block;
  flex: none;
  vertical-align: middle;
}

.k-icon--spin {
  animation: k-spin 0.9s linear infinite;
}
</style>
