<script setup>
import { computed, ref, useId } from 'vue'
import HubTopbar from '../../widgets/app-topbar/HubTopbar.vue'
import StatusBadge from '../../shared/ui/StatusBadge.vue'
import UiIcon from '../../shared/ui/UiIcon.vue'
import VaultIcon from '../../entities/profile/ui/VaultIcon.vue'
import { cancelProfileSync, pauseProfile, resumeProfile, triggerSync } from '../../entities/daemon/daemon.js'
import { pushToast } from '../../shared/ui/useToasts.js'
import { useProfileActivity } from '../../entities/profile/useProfileActivity.js'
import { useI18n } from '../../shared/i18n/index.js'
import { translateApiError } from '../../shared/lib/errors.js'

const { t } = useI18n()

const props = defineProps({
  profileName: { type: String, required: true },
  profiles: { type: Array, default: () => [] },
  daemonState: { type: Object, default: null },
  activeTab: { type: String, default: 'overview' },
  conflictCount: { type: Number, default: 0 },
})
const emit = defineEmits(['select-tab', 'switch-profile', 'open-unlock', 'open-system', 'preview', 'refresh'])
const busy = ref(false)
const syncReasonId = useId()
const tabIcons = {
  overview: 'layout-dashboard',
  files: 'folder-open',
  history: 'history',
  conflicts: 'git-compare',
  settings: 'settings',
}
const activeProfile = computed(() => props.profiles.find((profile) => profile.name === props.profileName) || null)
const state = computed(() => props.daemonState?.state || 'unknown')
const isPaused = computed(() => Boolean(props.daemonState?.paused ?? activeProfile.value?.paused))
const isRunning = computed(() => state.value === 'running_sync')
const isLocked = computed(() => props.daemonState?.locked || state.value === 'locked')
const { runningJob, externalBusy, blockedReason } = useProfileActivity(() => props.profileName)
const badgeState = computed(() => {
  if (isRunning.value) return 'running_sync'
  if (runningJob.value) return 'running'
  if (externalBusy.value) {
    return props.daemonState?.active_operation === 'external' ? 'external' : 'running'
  }
  if (isPaused.value) return 'paused'
  if ((!state.value || state.value === 'idle' || state.value === 'unknown') &&
      ['initialized', 'problem'].includes(activeProfile.value?.state)) {
    return activeProfile.value.state
  }
  return state.value
})
const previewBlocked = computed(() => (isRunning.value ? t('workspace.syncInProgress') : blockedReason.value))
const syncDisabledReason = computed(() => {
  if (isRunning.value || isLocked.value) return ''
  if (isPaused.value) return t('profile.pausedSyncHint')
  return blockedReason.value || ''
})

async function sync() {
  if (busy.value || syncDisabledReason.value) return
  if (isLocked.value) {
    emit('open-unlock')
    return
  }
  const wasRunning = isRunning.value
  busy.value = true
  try {
    const response = wasRunning
      ? await cancelProfileSync(props.profileName)
      : await triggerSync({ profile: props.profileName })
    const failure = response?.failures?.[0]
    pushToast(
      failure
        ? translateApiError(failure.detail || failure, t, 'overview.actionFailed').message
        : t(wasRunning ? 'overview.syncCancelled' : 'overview.syncQueued'),
      failure ? 'error' : 'ok'
    )
    emit('refresh')
  } catch (error) {
    pushToast(translateApiError(error, t, 'overview.actionFailed').message, 'error')
  } finally {
    busy.value = false
  }
}

async function togglePause() {
  if (busy.value || !activeProfile.value) return
  const pausing = !isPaused.value
  busy.value = true
  try {
    await (pausing ? pauseProfile(props.profileName) : resumeProfile(props.profileName))
    pushToast(t(pausing ? 'overview.paused' : 'overview.resumed'), 'ok')
    emit('refresh')
  } catch (error) {
    pushToast(translateApiError(error, t, 'overview.actionFailed').message, 'error')
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <HubTopbar @open-system="emit('open-system')" />
  <header class="k-workspace-header">
    <RouterLink :to="{ name: 'hub', query: { profile: profileName } }" class="k-back-link">
      <span class="k-row k-row--sm"><UiIcon name="arrow-left" :size="16" /><span>{{ t('workspace.backToProfiles') }}</span></span>
    </RouterLink>
    <div class="k-section-header k-workspace-heading">
      <div class="k-row">
        <VaultIcon :profile="profileName" :icon="activeProfile?.icon" size="md" />
        <h1>{{ profileName }}</h1>
        <StatusBadge :state="badgeState" />
      </div>
      <div v-if="profiles.some((profile) => profile.name === profileName)" class="k-row k-workspace-actions">
        <select v-if="profiles.length > 1" class="k-input k-profile-picker" :value="profileName"
          :aria-label="t('overview.switchProfile')" @change="emit('switch-profile', $event.target.value)">
          <option v-for="profile in profiles" :key="profile.name" :value="profile.name">{{ profile.name }}</option>
        </select>
        <button type="button" class="k-btn" :disabled="Boolean(previewBlocked)" :title="previewBlocked || undefined"
          @click="emit('preview')">
          <UiIcon name="eye" :size="16" />
          <span>{{ t('overview.preview') }}</span>
        </button>
        <button type="button" class="k-btn" :disabled="busy" @click="togglePause">
          <UiIcon :name="isPaused ? 'play' : 'pause'" :size="16" />
          <span>{{ t(isPaused ? 'profile.resume' : 'profile.pause') }}</span>
        </button>
        <span class="k-btn-wrap" :title="syncDisabledReason || undefined">
          <button type="button" class="k-btn" :class="isRunning ? 'k-btn--danger' : 'k-btn--primary'"
            :disabled="busy || Boolean(syncDisabledReason)"
            :aria-describedby="syncDisabledReason ? syncReasonId : undefined"
            @click="sync">
            <UiIcon :name="isLocked ? 'lock-keyhole' : isRunning ? 'x' : 'refresh-cw'" :size="16" />
            <span>{{ isLocked ? t('profile.unlock') : isRunning ? t('profile.cancelSync') : t('profile.syncNow') }}</span>
          </button>
        </span>
        <small v-if="syncDisabledReason" :id="syncReasonId" class="k-muted">{{ syncDisabledReason }}</small>
      </div>
    </div>
    <div class="k-workspace-nav">
      <nav class="k-tabs" :aria-label="t('overview.profileSections')">
        <button v-for="tab in Object.keys(tabIcons)" :key="tab" type="button" class="k-tab"
          :class="{ 'k-tab--active': activeTab === tab }" :aria-current="activeTab === tab ? 'page' : undefined"
          @click="emit('select-tab', tab)">
          <UiIcon :name="tabIcons[tab]" :size="16" />
          <span>{{ t('workspace.tab.' + tab) }}</span>
          <span v-if="tab === 'conflicts' && conflictCount > 0" class="k-tab-count">{{ conflictCount }}</span>
        </button>
      </nav>
      <button
        type="button"
        class="k-tab k-maintenance-link"
        :class="{ 'k-tab--active': activeTab === 'maintenance', 'k-maintenance-link--busy': Boolean(runningJob) }"
        :aria-current="activeTab === 'maintenance' ? 'page' : undefined"
        @click="emit('select-tab', 'maintenance')"
      >
        <UiIcon name="wrench" :size="16" class="k-maintenance-ico" />
        <span>{{ t('workspace.tab.maintenance') }}</span>
        <span v-if="runningJob" class="k-maintenance-dot" aria-hidden="true" />
      </button>
    </div>
  </header>
</template>
