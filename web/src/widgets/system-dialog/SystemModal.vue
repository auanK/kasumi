<script setup>
import { ref, watch } from 'vue'
import BaseModal from '../../shared/ui/BaseModal.vue'
import UiIcon from '../../shared/ui/UiIcon.vue'
import SystemDaemonTab from './SystemDaemonTab.vue'
import SystemDiagnosticsTab from './SystemDiagnosticsTab.vue'
import SystemLogsTab from './SystemLogsTab.vue'
import OfflineRecoveryModal from '../../features/offline-recovery/OfflineRecoveryModal.vue'
import { t } from '../../shared/i18n/index.js'

const props = defineProps({
  open: { type: Boolean, default: false },
  initialTab: { type: String, default: 'daemon' },
})

const emit = defineEmits(['close'])
const activeTab = ref('daemon')
const recoveryOpen = ref(false)
watch(() => props.open, (open) => {
  if (open) activeTab.value = props.initialTab
}, { immediate: true })

function openOfflineRecovery() {
  emit('close')
  recoveryOpen.value = true
}
</script>

<template>
  <BaseModal :open="open" :title="t('system.title')" wide @close="emit('close')">
    <div class="k-segmented k-system-tabs" role="group" :aria-label="t('system.title')">
      <button
        type="button"
        class="k-seg-btn k-row k-row--sm"
        :class="{ 'k-seg-btn--active': activeTab === 'daemon' }"
        :aria-pressed="activeTab === 'daemon'"
        @click="activeTab = 'daemon'"
      >
        <UiIcon name="server" :size="16" />
        {{ t('system.tabDaemon') }}
      </button>
      <button
        type="button"
        class="k-seg-btn k-row k-row--sm"
        :class="{ 'k-seg-btn--active': activeTab === 'logs' }"
        :aria-pressed="activeTab === 'logs'"
        @click="activeTab = 'logs'"
      >
        <UiIcon name="scroll-text" :size="16" />
        {{ t('system.tabLogs') }}
      </button>
      <button
        type="button"
        class="k-seg-btn k-row k-row--sm"
        :class="{ 'k-seg-btn--active': activeTab === 'diagnostics' }"
        :aria-pressed="activeTab === 'diagnostics'"
        @click="activeTab = 'diagnostics'"
      >
        <UiIcon name="stethoscope" :size="16" />
        {{ t('system.tabDiagnostics') }}
      </button>
    </div>

    <SystemDaemonTab v-if="activeTab === 'daemon'" />
    <SystemLogsTab v-else-if="activeTab === 'logs'" />
    <SystemDiagnosticsTab v-else @open-recovery="openOfflineRecovery" />

    <template #footer>
      <button type="button" class="k-btn" @click="emit('close')">{{ t('common.close') }}</button>
    </template>
  </BaseModal>

  <OfflineRecoveryModal :open="recoveryOpen" @close="recoveryOpen = false" />
</template>

<style scoped>
.k-system-tabs {
  flex-shrink: 0;
  flex-wrap: wrap;
}

.k-system-tabs > button {
  min-height: 36px;
}
</style>
