<script setup>
import UiIcon from '../../shared/ui/UiIcon.vue'
import { t } from '../../shared/i18n/index.js'

defineProps({
  search: { type: String, default: '' },
})

const emit = defineEmits(['update:search'])
</script>

<template>
  <div class="k-search-wrap k-hub-search">
    <UiIcon name="search" :size="15" class="k-search-icon" />
    <input
      :value="search"
      type="search"
      class="k-input k-input--compact k-hub-search-input"
      :aria-label="t('hub.searchPlaceholder')"
      :placeholder="t('hub.searchPlaceholder')"
      @input="emit('update:search', $event.target.value)"
    />
  </div>
</template>

<style scoped>
.k-hub-search {
  width: clamp(160px, 16vw, 220px);
}

.k-hub-search-input {
  background: var(--k-surface);
  border-color: var(--k-border-subtle);
  font-size: var(--k-font-sm);
}

.k-hub-search-input:focus {
  background: var(--k-input-bg);
  border-color: var(--k-primary);
}
</style>
