<script setup>
import { computed, nextTick, onMounted, ref, watch } from 'vue'
import EmptyState from '../../shared/ui/EmptyState.vue'
import UiButton from '../../shared/ui/UiButton.vue'
import UiSkeleton from '../../shared/ui/UiSkeleton.vue'
import SystemModal from '../../widgets/system-dialog/SystemModal.vue'
import PreviewChangesModal from '../../features/sync-preview/PreviewChangesModal.vue'
import UnlockModal from '../../features/unlock-profile/UnlockModal.vue'
import CreateProfileWizardModal from '../../features/create-profile/CreateProfileWizardModal.vue'
import OfflineRecoveryModal from '../../features/offline-recovery/OfflineRecoveryModal.vue'
import HubToolbar from './HubToolbar.vue'
import HubTopbar from '../../widgets/app-topbar/HubTopbar.vue'
import ProfileCard from './ProfileCard.vue'
import ServicePanel from './ServicePanel.vue'
import { triggerSync } from '../../entities/daemon/daemon.js'
import { useProfiles } from '../../entities/profile/useProfiles.js'
import { pushToast } from '../../shared/ui/useToasts.js'
import { useI18n } from '../../shared/i18n/index.js'
import { translateApiError } from '../../shared/lib/errors.js'
import { normalizeSearchText } from '../../shared/lib/format.js'

const { t } = useI18n()

const props = defineProps({ initialProfile: { type: String, default: '' } })
const emit = defineEmits(['open-profile'])
const { profiles, loading, loaded, error, daemonMap, refreshProfiles } = useProfiles()
const search = ref('')
const selected = ref(props.initialProfile)
const systemTab = ref('')
const wizardOpen = ref(false)
const recoveryOpen = ref(false)
const unlockTarget = ref(null)
const previewTarget = ref('')
const syncingAll = ref(false)

const rows = computed(() => profiles.value.map((profile) => {
  const live = daemonMap.value.get(profile.name) || profile.daemon || {}
  return {
    profile,
    live,
    paused: Boolean(live.paused ?? profile.paused),
  }
}))
const activeCount = computed(() => rows.value.filter((row) => !row.paused).length)
const filteredRows = computed(() => {
  const query = normalizeSearchText(search.value.trim())
  return rows.value.filter(({ profile }) =>
    !query || normalizeSearchText([profile.name, profile.local_dir, profile.remote_dir].join(' ')).includes(query)
  )
})
const expandedName = computed(() => selected.value)

function toggleProfile(name) {
  selected.value = selected.value === name ? '' : name
}

function revealProfile(name) {
  if (!profiles.value.some((profile) => profile.name === name)) return
  search.value = ''
  selected.value = name
  nextTick(() => document.getElementById('summary-' + name)?.focus())
}

function openProfile(profile, tab) {
  emit('open-profile', profile.name, tab)
}

function refresh() {
  return refreshProfiles().catch(() => {})
}

async function onCreated(name) {
  await refresh()
  revealProfile(name)
}

async function handleSyncAll() {
  syncingAll.value = true
  try {
    const response = await triggerSync({ wait: false })
    const failures = response?.failures || []
    pushToast(
      failures.length
        ? translateApiError(failures[0].detail || failures[0], t, 'overview.actionFailed').message
        : t('overview.syncQueued'),
      failures.length ? 'error' : 'ok'
    )
    await refresh()
  } catch (err) {
    pushToast(translateApiError(err, t, 'overview.actionFailed').message, 'error')
  } finally {
    syncingAll.value = false
  }
}

watch(search, () => {
  if (selected.value && !filteredRows.value.some(({ profile }) => profile.name === selected.value)) selected.value = ''
})
onMounted(() => {
  if (!loaded.value) refresh()
})
</script>

<template>
  <div class="k-hub-shell">
    <HubTopbar @open-system="systemTab = 'daemon'" />
    <main class="k-hub-content">
      <div v-if="error" class="k-alert k-alert--error" role="alert">
        {{ error }}
        <button type="button" class="k-btn k-btn--compact" @click="refresh">{{ t('common.refresh') }}</button>
      </div>

      <div class="k-dashboard">
        <section class="k-profile-list" aria-labelledby="profiles-heading">
          <header class="k-section-header">
            <h1 id="profiles-heading">{{ t('hub.title') }}</h1>
            <div class="k-row">
              <HubToolbar v-if="profiles.length > 1" v-model:search="search" />
              <UiButton
                v-if="profiles.length > 1"
                size="sm"
                icon="refresh-cw"
                :loading="syncingAll"
                :disabled="syncingAll || activeCount === 0"
                @click="handleSyncAll"
              >
                {{ t('hub.syncAll') }}
              </UiButton>
              <UiButton size="sm" variant="ghost" icon="life-buoy" @click="recoveryOpen = true">
                {{ t('hub.offlineRecovery') }}
              </UiButton>
              <UiButton v-if="profiles.length" size="sm" variant="primary" icon="plus" @click="wizardOpen = true">
                {{ t('hub.newProfile') }}
              </UiButton>
            </div>
          </header>

          <UiSkeleton v-if="loading && profiles.length === 0" :rows="4" variant="card" />
          <EmptyState v-else-if="profiles.length === 0 && !error" icon="folder-open" :title="t('hub.emptyTitle')" :description="t('hub.emptyHint')">
            <div class="k-row k-row--sm k-row--center">
              <UiButton variant="primary" icon="plus" @click="wizardOpen = true">{{ t('hub.newProfile') }}</UiButton>
              <UiButton variant="ghost" icon="life-buoy" @click="recoveryOpen = true">{{ t('hub.offlineRecovery') }}</UiButton>
            </div>
          </EmptyState>
          <template v-else-if="profiles.length">
            <EmptyState v-if="filteredRows.length === 0" icon="search-x" :title="t('hub.filterEmptyTitle')" :description="t('hub.filterEmptyHint')" />
            <div v-else class="k-profile-table">
              <div class="k-profile-columns" aria-hidden="true">
                <span>{{ t('wizard.name') }}</span>
                <span class="k-profile-last">{{ t('profile.lastSync') }}</span>
                <span>{{ t('overview.status') }}</span>
              </div>
              <ProfileCard v-for="{ profile, live } in filteredRows" :key="profile.name"
                :profile="profile" :daemon-state="live" :expanded="expandedName === profile.name"
                @toggle="toggleProfile" @edit="openProfile($event, 'settings')" @browse="openProfile($event, 'files')"
                @preview="previewTarget = $event.name" @unlock="unlockTarget = $event" @refresh="refresh" />
            </div>
          </template>
        </section>

        <ServicePanel @open-system="systemTab = $event" @open-profile="revealProfile" />
      </div>
    </main>
    <SystemModal :open="Boolean(systemTab)" :initial-tab="systemTab" @close="systemTab = ''" />
    <PreviewChangesModal :profile="previewTarget" @close="previewTarget = ''" />
    <CreateProfileWizardModal :open="wizardOpen" @close="wizardOpen = false" @created="onCreated" />
    <OfflineRecoveryModal :open="recoveryOpen" @close="recoveryOpen = false" />
    <UnlockModal :open="Boolean(unlockTarget)" :profile="unlockTarget" @close="unlockTarget = null" @unlocked="refresh" />
  </div>
</template>
