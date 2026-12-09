<script setup>
import { computed, ref, watch } from 'vue'
import UiIcon from './UiIcon.vue'
import { useFolderColor } from '../preferences/useFolderColor.js'
import { resolvePapirusFileIcon } from '../icons/papirus.js'

const { folderColor } = useFolderColor()

const props = defineProps({
  category: { type: String, default: 'binary' },
  ext: { type: String, default: '' },
  name: { type: String, default: '' },
  open: { type: Boolean, default: false },
  size: { type: String, default: 'sm' },
})

const imgFailed = ref(false)
watch(
  () => [props.category, props.ext, props.name, props.open],
  () => {
    imgFailed.value = false
  },
)

const CATEGORY_TO_LUCIDE = {
  directory: 'folder',
  image: 'file-image',
  video: 'file-video',
  audio: 'file-audio',
  pdf: 'file-text',
  code: 'file-code',
  text: 'file-text',
  document: 'file-text',
  archive: 'file-archive',
  executable: 'box',
  binary: 'file',
}

const SIZE_PX = {
  sm: 16,
  md: 20,
  lg: 24,
  xl: 48,
}

const papirusUrl = computed(() =>
  resolvePapirusFileIcon({
    category: props.category,
    ext: props.ext,
    name: props.name,
    open: props.open,
    folderColor: folderColor.value,
  }),
)
const iconName = computed(() => CATEGORY_TO_LUCIDE[props.category] || 'file')
const pxSize = computed(() => SIZE_PX[props.size] || 16)
</script>

<template>
  <span
    class="k-ftype-icon"
    :class="[`k-ftype-icon--${size}`, `k-ftype-icon--${category}`]"
    :data-category="category"
    aria-hidden="true"
  >
    <img
      v-if="papirusUrl && !imgFailed"
      :src="papirusUrl"
      alt=""
      class="k-ftype-papirus"
      :width="pxSize"
      :height="pxSize"
      decoding="async"
      @error="imgFailed = true"
    />
    <UiIcon v-else :name="iconName" :size="pxSize" class="k-ftype-svg" />
  </span>
</template>

<style scoped>
.k-ftype-icon {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  flex: none;
  color: var(--k-text-muted);
}

.k-ftype-icon--sm { width: 16px; height: 16px; }
.k-ftype-icon--md { width: 20px; height: 20px; }
.k-ftype-icon--lg { width: 24px; height: 24px; }
.k-ftype-icon--xl { width: 56px; height: 56px; }

.k-ftype-papirus {
  display: block;
  width: 100%;
  height: 100%;
  object-fit: contain;
  filter: var(--k-icon-shadow);
}

.k-ftype-svg { display: block; }

.k-ftype-icon--directory { color: var(--k-folder); }
.k-ftype-icon--image { color: var(--k-info); }
.k-ftype-icon--video { color: var(--k-lavender); }
.k-ftype-icon--audio { color: var(--k-ok); }
.k-ftype-icon--pdf { color: var(--k-error); }
.k-ftype-icon--code { color: var(--k-info-hover); }
.k-ftype-icon--text { color: var(--k-text); }
.k-ftype-icon--document { color: var(--k-info); }
.k-ftype-icon--archive { color: var(--k-warn); }
.k-ftype-icon--executable { color: var(--k-text-muted); }
.k-ftype-icon--binary { color: var(--k-text-faint); }
</style>
