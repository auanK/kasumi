<script setup>
import { computed, onMounted, ref, watch } from 'vue'
import EmptyState from '../../shared/ui/EmptyState.vue'
import JobProgressPanel from '../../entities/job/ui/JobProgressPanel.vue'
import SystemModal from '../../widgets/system-dialog/SystemModal.vue'
import { useDaemonStream } from '../../entities/daemon/useDaemonStream.js'
import { useProfiles } from '../../entities/profile/useProfiles.js'
import { t } from '../../shared/i18n/index.js'
import PreviewChangesModal from '../../features/sync-preview/PreviewChangesModal.vue'
import ProfileOverview from '../../widgets/profile-overview/ProfileOverview.vue'
import SyncProgressPanel from '../../entities/job/ui/SyncProgressPanel.vue'
import WorkspaceTopbar from './WorkspaceTopbar.vue'
import ConflictsTab from '../../widgets/profile-conflicts/ConflictsTab.vue'
import FilesTab from '../../widgets/file-explorer/FilesTab.vue'
import HistoryTab from '../../widgets/profile-history/HistoryTab.vue'
import MaintenanceTab from '../../widgets/profile-maintenance/MaintenanceTab.vue'
import SettingsTab from '../../widgets/profile-settings/SettingsTab.vue'
import UnlockModal from '../../features/unlock-profile/UnlockModal.vue'

const props = defineProps({
  profileName: { type: String, required: true },
  activeTab: { type: String, required: true },
})
const emit = defineEmits(['select-tab', 'switch-profile', 'leave-workspace', 'open-settings'])
const { profiles, loaded, error, daemonMap, refreshProfiles } = useProfiles()
const stream = useDaemonStream()

const systemOpen = ref(false)
const unlockOpen = ref(false)
const previewTarget = ref('')
const conflictCount = ref(0)
const restoreRequest = ref({ open: false, commit: '', prefix: '' })
const fileFolder = ref('')
const fileSource = ref('local')
const fileSnapshot = ref('')

const activeProfile = computed(
  () => profiles.value.find((p) => p.name === props.profileName) || null
)
const activeDaemonState = computed(() => daemonMap.value.get(props.profileName) || activeProfile.value?.daemon || null)
const activeJob = computed(() =>
  (stream.jobs || []).find(
    (job) => job.profile === props.profileName && job.state === 'running' && job.operation !== 'preview'
  ) || null
)

function selectTab(tab) {
  emit('select-tab', tab)
}

function switchProfile(nextName) {
  emit('switch-profile', nextName)
}

function refresh() {
  return refreshProfiles().catch(() => {})
}

function openRestoreForCommit(commitId) {
  restoreRequest.value = { open: true, commit: commitId, prefix: '' }
  selectTab('files')
}

function openFilesForCommit(commitId) {
  fileSource.value = 'vault'
  fileSnapshot.value = commitId || ''
  fileFolder.value = ''
  selectTab('files')
}

watch(() => props.profileName, () => {
  previewTarget.value = ''
  conflictCount.value = 0
  fileFolder.value = ''
  fileSource.value = 'local'
  fileSnapshot.value = ''
  restoreRequest.value = { open: false, commit: '', prefix: '' }
})

onMounted(async () => {
  if (!loaded.value) {
    await refresh()
  }
})
</script>

<template>
  <div class="k-workspace-shell">
    <WorkspaceTopbar
      :profile-name="profileName"
      :profiles="profiles"
      :daemon-state="activeDaemonState"
      :active-tab="activeTab"
      :conflict-count="conflictCount"
      @select-tab="selectTab"
      @switch-profile="switchProfile"
      @open-unlock="unlockOpen = true"
      @open-system="systemOpen = true"
      @preview="previewTarget = profileName"
      @refresh="refresh"
    />

    <div v-if="loaded && !activeProfile" class="k-workspace-scroll">
      <div class="k-readable-canvas">
        <EmptyState :title="t('overview.notFound', { name: profileName })">
          <RouterLink to="/" class="k-btn k-btn--primary">← {{ t('workspace.backToProfiles') }}</RouterLink>
        </EmptyState>
      </div>
    </div>

    <SyncProgressPanel v-if="activeDaemonState?.state === 'running_sync'" :live="activeDaemonState" />
    <JobProgressPanel v-else-if="activeJob" :job="activeJob" />
    <main v-if="activeProfile || !loaded" class="k-workspace-body">
      <div v-if="!activeProfile" class="k-workspace-scroll" role="status">
        {{ error || t('common.loading') }}
        <button v-if="error" type="button" class="k-btn k-btn--compact" @click="refresh">{{ t('common.refresh') }}</button>
      </div>
      <KeepAlive v-else :max="12">
        <div v-if="activeTab === 'overview'" :key="`${profileName}:overview`" class="k-workspace-scroll">
          <div class="k-card k-workspace-overview">
            <ProfileOverview :profile="activeProfile" :daemon-state="activeDaemonState" />
          </div>
        </div>
        <FilesTab
          v-else-if="activeTab === 'files'"
          v-model:folder="fileFolder"
          v-model:source="fileSource"
          v-model:snapshot="fileSnapshot"
          :key="`${profileName}:files`"
          :profile="profileName"
          :locked="Boolean(activeDaemonState?.locked)"
          :paused="Boolean(activeDaemonState?.paused ?? activeProfile?.paused)"
          :local-dir="activeProfile?.local_dir || ''"
          :pending-restore="restoreRequest"
          @clear-pending-restore="restoreRequest = { open: false, commit: '', prefix: '' }"
        />
        <HistoryTab
          v-else-if="activeTab === 'history'"
          :key="`${profileName}:history`"
          :profile="profileName"
          @restore-commit="openRestoreForCommit"
          @browse-commit="openFilesForCommit"
        />
        <ConflictsTab
          v-else-if="activeTab === 'conflicts'"
          :key="`${profileName}:conflicts`"
          :profile="profileName"
          @count="conflictCount = $event"
        />
        <MaintenanceTab
          v-else-if="activeTab === 'maintenance'"
          :key="`${profileName}:maintenance`"
          :profile="profileName"
          :profile-data="activeProfile"
        />
        <SettingsTab
          v-else
          :key="`${profileName}:settings`"
          :profile="activeProfile"
          :daemon-state="activeDaemonState"
          @refresh="refresh"
          @open-unlock="unlockOpen = true"
          @deleted="() => { refresh(); emit('leave-workspace') }"
          @cloned="async (dest) => { await refresh(); if (dest) emit('open-settings', dest) }"
          @renamed="async (next) => { await refresh(); emit('open-settings', next) }"
        />
      </KeepAlive>
    </main>

    <SystemModal :open="systemOpen" @close="systemOpen = false" />
    <PreviewChangesModal :profile="previewTarget" @close="previewTarget = ''" />
    <UnlockModal
      :open="unlockOpen"
      :profile="activeProfile"
      @close="unlockOpen = false"
      @unlocked="refresh"
    />
  </div>
</template>
