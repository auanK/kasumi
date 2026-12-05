<script setup>
import { computed, ref, watch } from 'vue'
import BaseModal from '../../shared/ui/BaseModal.vue'
import UiIcon from '../../shared/ui/UiIcon.vue'
import { useFolderColor } from '../../shared/preferences/useFolderColor.js'
import {
  PAPIRUS_FOLDER_COLORS,
  PAPIRUS_PLACES_CATALOG,
  buildPresetValueForColor,
  formatFolderColorLabel,
  getBasePresetValue,
  getFolderSwatchUrl,
  getPlaceIconForColor,
  parsePresetColor,
  resolveVaultPresetIcon,
  resolveVaultPresetLabel,
} from '../../shared/icons/papirus.js'
import { useI18n } from '../../shared/i18n/index.js'
import { normalizeSearchText } from '../../shared/lib/format.js'

const { t } = useI18n()
const { folderColor } = useFolderColor()

const props = defineProps({
  open: { type: Boolean, default: false },
  modelValue: { type: String, default: '' },
})

const emit = defineEmits(['close', 'select'])

const search = ref('')
const group = ref('all')
const selectedColor = ref('')

watch(
  () => props.open,
  (isOpen) => {
    if (isOpen) {
      search.value = ''
      group.value = 'all'
      selectedColor.value = parsePresetColor(props.modelValue)
    }
  },
)

function itemLabel(item) {
  if (item.labelKey) return t(item.labelKey)
  return item.label
}

const activeBaseValue = computed(() => {
  const val = props.modelValue || ''
  if (!val || val.startsWith('custom:')) return ''
  return getBasePresetValue(val)
})

const previewColor = computed(() => selectedColor.value || folderColor.value)

const currentSelection = computed(() => {
  const val = props.modelValue || ''
  if (!val) {
    return {
      value: '',
      label: t('settings.iconAuto'),
      url: resolveVaultPresetIcon('preset:default', folderColor.value),
    }
  }
  if (val.startsWith('custom:')) {
    return {
      value: val,
      label: t('settings.iconCustom'),
      url: resolveVaultPresetIcon('preset:default', folderColor.value),
    }
  }
  return {
    value: val,
    label: resolveVaultPresetLabel(val, t),
    url: resolveVaultPresetIcon(val, folderColor.value),
  }
})

const filteredPlaces = computed(() => {
  const q = normalizeSearchText(search.value.trim())
  return PAPIRUS_PLACES_CATALOG.filter((item) => {
    if (group.value !== 'all' && item.group !== group.value) return false
    if (!q) return true
    const haystack = normalizeSearchText(`${itemLabel(item)} ${item.slug} ${item.keywords || ''}`)
    return haystack.includes(q)
  })
})

function tileTargetValue(item) {
  if (item.group === 'colors') return item.value
  return buildPresetValueForColor(item.value, selectedColor.value)
}

function isTileSelected(item) {
  const val = props.modelValue || ''
  if (!val) return false
  if (item.group === 'colors') return val === item.value
  if (selectedColor.value) {
    return val === buildPresetValueForColor(item.value, selectedColor.value)
  }
  return activeBaseValue.value === item.value && !parsePresetColor(val)
}

function chooseItem(item) {
  choose(tileTargetValue(item))
}

function choose(value) {
  emit('select', value)
  emit('close')
}
</script>

<template>
  <BaseModal :open="open" :title="t('settings.iconPickerTitle')" wide @close="emit('close')">
    <div class="k-stack">
      <div class="k-picker-current" data-testid="picker-current-selection">
        <div class="k-row k-row--sm k-min-w-0">
          <img :src="currentSelection.url" alt="" class="k-picker-current-img k-picker-shadow" decoding="async" />
          <div class="k-min-w-0">
            <div class="k-text-xs k-muted">{{ t('settings.iconCurrentSelection') }}</div>
            <strong class="k-truncate">{{ currentSelection.label }}</strong>
          </div>
        </div>
        <span class="k-row k-row--sm k-text-xs k-muted">
          <UiIcon name="check" :size="14" />
          <span>{{ t('settings.iconSelectedBadge') }}</span>
        </span>
      </div>

      <div class="k-row k-row--between k-row--wrap">
        <div class="k-search-wrap k-picker-search">
          <UiIcon name="search" :size="16" class="k-search-icon" />
          <input
            v-model="search"
            type="search"
            class="k-input k-input--compact"
            :aria-label="t('settings.iconPickerSearch')"
            :placeholder="t('settings.iconPickerSearch')"
          />
        </div>
        <div class="k-segmented" role="group" :aria-label="t('settings.iconPickerTitle')">
          <button
            type="button"
            class="k-seg-btn"
            :class="{ 'k-seg-btn--active': group === 'all' }"
            @click="group = 'all'"
          >
            {{ t('settings.iconGroupAll') }}
          </button>
          <button
            type="button"
            class="k-seg-btn"
            :class="{ 'k-seg-btn--active': group === 'topics' }"
            @click="group = 'topics'"
          >
            {{ t('settings.iconGroupTopics') }}
          </button>
          <button
            type="button"
            class="k-seg-btn"
            :class="{ 'k-seg-btn--active': group === 'colors' }"
            @click="group = 'colors'"
          >
            {{ t('settings.iconGroupColors') }}
          </button>
        </div>
      </div>

      <div v-if="group !== 'colors'" class="k-field">
        <span class="k-field-label">
          {{ t('settings.folderColorLabel') }} ·
          {{
            selectedColor
              ? formatFolderColorLabel(selectedColor, t)
              : `${t('settings.folderColorSystem')} (${formatFolderColorLabel(folderColor, t)})`
          }}
        </span>
        <div class="k-color-swatches" role="group" :aria-label="t('settings.folderColorLabel')">
          <button
            type="button"
            class="k-btn k-btn--compact"
            :class="{ 'k-btn--primary': selectedColor === '' }"
            :aria-pressed="selectedColor === ''"
            data-picker-color="system"
            @click="selectedColor = ''"
          >
            <img :src="getFolderSwatchUrl(folderColor)" alt="" class="k-picker-mini k-picker-shadow" decoding="async" />
            <span>{{ t('settings.folderColorSystem') }}</span>
          </button>
          <button
            v-for="color in PAPIRUS_FOLDER_COLORS"
            :key="color"
            type="button"
            class="k-swatch-btn"
            :class="{ 'k-swatch-btn--active': selectedColor === color }"
            :aria-pressed="selectedColor === color"
            :data-picker-color="color"
            :title="formatFolderColorLabel(color, t)"
            @click="selectedColor = color"
          >
            <img :src="getFolderSwatchUrl(color)" alt="" class="k-swatch-img k-picker-shadow" decoding="async" />
          </button>
        </div>
      </div>

      <div class="k-row k-row--between k-row--wrap">
        <button
          type="button"
          class="k-btn k-btn--compact"
          :class="{ 'k-btn--primary': modelValue === '' }"
          :aria-pressed="modelValue === ''"
          @click="choose('')"
        >
          <img :src="resolveVaultPresetIcon('preset:default', folderColor)" alt="" class="k-picker-mini k-picker-shadow" />
          <span>{{ t('settings.iconAuto') }}</span>
        </button>
        <span class="k-faint k-text-xs">
          {{ t('settings.iconPickerCount', { count: filteredPlaces.length }) }}
        </span>
      </div>

      <div class="k-icon-grid k-scroll-md" role="list">
        <button
          v-for="item in filteredPlaces"
          :key="item.value"
          type="button"
          role="listitem"
          class="k-icon-tile"
          :class="{ 'k-icon-tile--active': isTileSelected(item) }"
          :aria-pressed="isTileSelected(item)"
          :data-preset="tileTargetValue(item)"
          :title="itemLabel(item)"
          @click="chooseItem(item)"
        >
          <span v-if="isTileSelected(item)" class="k-icon-tile-check" aria-hidden="true">
            <UiIcon name="check" :size="12" :stroke-width="2.5" />
          </span>
          <img
            :src="getPlaceIconForColor(item, previewColor)"
            alt=""
            class="k-icon-tile-img k-picker-shadow"
            decoding="async"
          />
          <span class="k-icon-tile-label k-truncate">{{ itemLabel(item) }}</span>
        </button>
      </div>
    </div>

    <template #footer>
      <button type="button" class="k-btn" @click="emit('close')">{{ t('common.close') }}</button>
    </template>
  </BaseModal>
</template>

<style scoped>
.k-picker-current {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: var(--k-space-3);
  padding: 10px 12px;
  border: 1px solid var(--k-active-border);
  border-radius: var(--k-radius-sm);
  background: var(--k-active);
}

.k-picker-current-img {
  width: 32px;
  height: 32px;
  object-fit: contain;
  flex: none;
}

.k-picker-shadow {
  filter: var(--k-icon-shadow);
}

.k-picker-search {
  flex: 1 1 220px;
  max-width: 320px;
}

.k-picker-mini {
  width: 16px;
  height: 16px;
  object-fit: contain;
}

.k-color-swatches {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
}

.k-swatch-btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 30px;
  height: 30px;
  padding: 4px;
  border: 1px solid var(--k-border-subtle);
  border-radius: var(--k-radius-xs);
  background: var(--k-input-bg);
  cursor: pointer;
}

.k-swatch-btn:hover {
  background: var(--k-hover);
  border-color: var(--k-border);
}

.k-swatch-btn--active {
  background: var(--k-active);
  border: 2px solid var(--k-primary-strong);
}

.k-swatch-img {
  width: 20px;
  height: 20px;
  object-fit: contain;
}

.k-icon-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(104px, 1fr));
  gap: 8px;
  max-height: min(50vh, 380px);
  padding: 2px;
}

.k-icon-tile {
  position: relative;
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  gap: 6px;
  padding: 10px 8px;
  border: 1px solid var(--k-border-subtle);
  border-radius: var(--k-radius-sm);
  background: var(--k-input-bg);
  color: var(--k-text-muted);
  cursor: pointer;
  min-width: 0;
  transition: background var(--k-duration-fast) var(--k-ease), border-color var(--k-duration-fast) var(--k-ease), color var(--k-duration-fast) var(--k-ease);
}

.k-icon-tile:hover {
  background: var(--k-hover);
  border-color: var(--k-border);
  color: var(--k-text);
}

.k-icon-tile--active {
  background: var(--k-active);
  border: 2px solid var(--k-primary-strong);
  color: var(--k-text);
}

.k-icon-tile-check {
  position: absolute;
  top: 5px;
  right: 5px;
  width: 18px;
  height: 18px;
  border-radius: 50%;
  background: var(--k-primary-strong);
  color: var(--k-primary-fg);
  display: inline-flex;
  align-items: center;
  justify-content: center;
}

.k-icon-tile-img {
  width: 36px;
  height: 36px;
  object-fit: contain;
  flex: none;
}

.k-icon-tile-label {
  width: 100%;
  text-align: center;
  font-size: 11.5px;
  line-height: 1.2;
}
</style>
