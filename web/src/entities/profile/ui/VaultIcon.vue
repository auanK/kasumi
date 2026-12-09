<script setup>
import { computed, ref, watch } from 'vue'
import UiIcon from '../../../shared/ui/UiIcon.vue'
import { useFolderColor } from '../../../shared/preferences/useFolderColor.js'
import { resolveVaultPresetIcon } from '../../../shared/icons/papirus.js'
import { encodeSegment } from '../../../shared/api/http.js'

const { folderColor } = useFolderColor()

const props = defineProps({
  profile: { type: String, required: true },
  icon: { type: String, default: '' },
  size: { type: String, default: 'sm' },
  previewAuto: { type: Boolean, default: false },
  previewUrl: { type: String, default: '' },
})

const imageFailed = ref(false)
watch([() => props.profile, () => props.icon, () => props.previewAuto, () => props.previewUrl], () => {
  imageFailed.value = false
})

const isPreset = computed(() => !props.previewUrl && props.icon?.startsWith('preset:'))
const isRemoteImage = computed(() => !isPreset.value && !imageFailed.value)
const iconUrl = computed(() => {
  if (props.previewUrl) return props.previewUrl
  const version = props.icon || 'auto'
  const base = `/v1/profiles/${encodeSegment(props.profile)}/icon?v=${encodeURIComponent(version)}`
  if (props.previewAuto && (!props.icon || props.icon === 'auto')) {
    return `${base}&mode=auto`
  }
  return base
})
const presetUrl = computed(() =>
  resolveVaultPresetIcon(isPreset.value ? props.icon : 'preset:default', folderColor.value),
)
const pxSize = computed(() => (props.size === 'md' ? 24 : 20))
</script>

<template>
  <span class="k-vault-icon" :class="`k-vault-icon--${size}`" aria-hidden="true">
    <img
      v-if="isRemoteImage"
      :src="iconUrl"
      alt=""
      class="k-vault-icon-img"
      @error="imageFailed = true"
    />
    <img
      v-else-if="presetUrl"
      :src="presetUrl"
      alt=""
      class="k-vault-icon-img k-vault-icon-papirus"
      :data-preset="isPreset ? icon : 'preset:default'"
      decoding="async"
    />
    <UiIcon v-else name="folder" :size="pxSize" class="k-vault-icon-svg" />
  </span>
</template>

<style scoped>
.k-vault-icon {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  color: var(--k-folder);
  flex: none;
}

.k-vault-icon--sm {
  width: 20px;
  height: 20px;
}

.k-vault-icon--md {
  width: 24px;
  height: 24px;
}

.k-vault-icon-img {
  width: 100%;
  height: 100%;
  object-fit: contain;
  border-radius: var(--k-radius-xs);
  filter: var(--k-icon-shadow);
}

.k-vault-icon-svg {
  display: block;
}
</style>
