<script setup>
import FileTypeIcon from '../../shared/ui/FileTypeIcon.vue'

defineProps({
  row: { type: Object, required: true },
  grid: { type: Boolean, default: false },
})
defineEmits(['load', 'error'])
</script>

<template>
  <span v-if="row.showThumb" class="k-explorer-thumb-frame" :class="{ 'k-explorer-thumb-frame--grid': grid }"
    :data-category="row.info.category">
    <img :src="row.thumbUrl" alt="" loading="lazy" decoding="async" class="k-explorer-thumb"
      @load="$emit('load')" @error="$emit('error')" />
    <span v-if="grid && row.info.isVideo" class="k-explorer-video-badge" aria-hidden="true">▶</span>
  </span>
  <span v-else :class="{ 'k-explorer-icon-slot': grid }">
    <FileTypeIcon :category="row.info.category" :ext="row.info.ext" :name="row.item.name" :size="grid ? 'xl' : 'sm'" />
  </span>
</template>

<style scoped>
.k-explorer-thumb-frame,
.k-explorer-icon-slot {
  position: relative;
  display: flex;
  align-items: center;
  justify-content: center;
  flex: none;
}

.k-explorer-thumb-frame {
  width: 20px;
  height: 20px;
  border-radius: var(--k-radius-xs);
  border: 1px solid var(--k-border-subtle);
  background: var(--k-surface-recessed);
  overflow: hidden;
}

.k-explorer-thumb-frame--grid,
.k-explorer-icon-slot {
  width: 104px;
  height: 76px;
}

.k-explorer-thumb {
  width: 100%;
  height: 100%;
  object-fit: contain;
  display: block;
}

.k-explorer-video-badge {
  position: absolute;
  right: 5px;
  bottom: 5px;
  padding: 1px 5px;
  border-radius: 2px;
  background: var(--k-thumb-overlay);
  color: var(--k-thumb-overlay-fg);
  font-size: 9px;
  line-height: 1.3;
  pointer-events: none;
}
</style>
