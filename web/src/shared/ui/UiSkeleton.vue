<script setup>
defineProps({
  rows: { type: Number, default: 3 },
  variant: { type: String, default: 'row' }, // row | card | text
})
</script>

<template>
  <div class="k-stack--sm" aria-busy="true" role="status">
    <div
      v-for="idx in rows"
      :key="idx"
      class="k-skeleton"
      :class="`k-skeleton--${variant}`"
    />
  </div>
</template>

<style scoped>
.k-skeleton--row {
  height: 44px;
  width: 100%;
}

.k-skeleton--card {
  height: 76px;
  width: 100%;
  border-radius: var(--k-radius-sm);
}

.k-skeleton--text {
  height: 16px;
  width: 72%;
}
</style>
