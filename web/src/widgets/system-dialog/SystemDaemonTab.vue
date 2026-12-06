<script setup>
import { computed, ref, watch } from 'vue'
import ConfirmModal from '../../shared/ui/ConfirmModal.vue'
import ErrorBanner from '../../shared/ui/ErrorBanner.vue'
import StatusBadge from '../../shared/ui/StatusBadge.vue'
import UiIcon from '../../shared/ui/UiIcon.vue'
import {
  fetchWebConfig,
  reloadDaemonConfig,
  setAutostart,
  setTrayEnabled,
  stopDaemon,
  updateWebConfig,
} from '../../entities/daemon/daemon.js'
import { useDaemonStream } from '../../entities/daemon/useDaemonStream.js'
import { useFolderColor } from '../../shared/preferences/useFolderColor.js'
import { useTheme } from '../../shared/preferences/useTheme.js'
import { formatFolderColorLabel, getFolderSwatchUrl } from '../../shared/icons/papirus.js'
import { pushToast } from '../../shared/ui/useToasts.js'
import { useI18n } from '../../shared/i18n/index.js'
import { translateApiError } from '../../shared/lib/errors.js'
import { formatDuration } from '../../shared/lib/format.js'

const { t } = useI18n()
const { theme, setTheme } = useTheme()
const { folderColor, folderColors, setFolderColor } = useFolderColor()
const stream = useDaemonStream()
const busy = ref(false)
const stopConfirmOpen = ref(false)

const webBind = ref('')
const webPort = ref('')
const activePort = ref(null)
const allowedHostsText = ref('')
const skipHostCheck = ref(false)
const customBindMode = ref(false)
const webConfigBusy = ref(false)
const webConfigError = ref(null)
const restartRequired = ref(false)
const webConfigReady = ref(false)
let webConfigRevision = 0

const daemonUnavailable = computed(() => stream.streamState === 'offline' ||
  stream.streamState === 'reconnecting' || stream.daemonStatus?.running === false)
const daemonDetails = computed(() => daemonUnavailable.value ? null : stream.daemonStatus)
const webConfigDisabled = computed(() => daemonUnavailable.value ||
  !webConfigReady.value || webConfigBusy.value)

const listenMode = computed(() => {
  if (customBindMode.value) return 'custom'
  if (webBind.value === '127.0.0.1') return 'local'
  if (webBind.value === '0.0.0.0') return 'all'
  return 'custom'
})

const autostartInstalled = computed(() => Boolean(stream.daemonStatus?.autostart?.installed))
const trayStatus = computed(() => daemonDetails.value?.tray ?? null)
const trayEnabled = computed(() => trayStatus.value?.enabled ?? true)
const traySubtitle = computed(() => {
  if (!trayStatus.value) return t('system.traySubtitle')
  if (!trayStatus.value.supported) return t('system.trayUnavailable')
  if (trayEnabled.value && !trayStatus.value.active) return t('system.trayInactive')
  return t('system.traySubtitle')
})

function selectListenMode(mode) {
  if (mode === 'local') {
    customBindMode.value = false
    webBind.value = '127.0.0.1'
  } else if (mode === 'all') {
    customBindMode.value = false
    webBind.value = '0.0.0.0'
  } else {
    customBindMode.value = true
  }
}

watch([daemonUnavailable, () => stream.daemonInstance], async ([unavailable], _, onCleanup) => {
  const revision = ++webConfigRevision
  onCleanup(() => { webConfigRevision++ })
  webConfigReady.value = false
  webConfigError.value = null
  activePort.value = null
  webBind.value = ''
  webPort.value = ''
  allowedHostsText.value = ''
  skipHostCheck.value = false
  customBindMode.value = false
  restartRequired.value = false
  if (unavailable) return

  try {
    const cfg = await fetchWebConfig()
    if (revision !== webConfigRevision || daemonUnavailable.value) return
    if (!Number.isInteger(cfg?.port)) throw new Error(t('system.webLoadFailed'))
    webBind.value = cfg.bind || '127.0.0.1'
    webPort.value = cfg.port
    activePort.value = cfg.active_port ?? null
    allowedHostsText.value = Array.isArray(cfg.allowed_hosts)
      ? cfg.allowed_hosts.join(', ')
      : ''
    skipHostCheck.value = Boolean(cfg.skip_host_check)
    customBindMode.value = webBind.value !== '127.0.0.1' && webBind.value !== '0.0.0.0'
    webConfigReady.value = true
  } catch (err) {
    if (revision === webConfigRevision && !daemonUnavailable.value) {
      webConfigError.value = translateApiError(err, t, 'system.webLoadFailed')
    }
  }
}, { immediate: true })

async function handleSaveWebConfig() {
  if (webConfigDisabled.value) return
  const revision = webConfigRevision
  webConfigError.value = null
  webConfigBusy.value = true
  try {
    const hosts = allowedHostsText.value
      .split(',')
      .map((item) => item.trim())
      .filter(Boolean)
    const parsedPort = Number.parseInt(String(webPort.value), 10)
    const payload = {
      bind: webBind.value.trim() || '127.0.0.1',
      port: Number.isNaN(parsedPort) ? -1 : parsedPort,
      allowed_hosts: hosts,
      skip_host_check: Boolean(skipHostCheck.value),
    }
    const res = await updateWebConfig(payload)
    if (revision !== webConfigRevision || daemonUnavailable.value) return
    if (res) {
      webBind.value = res.bind || payload.bind
      if (Number.isFinite(Number(res.port))) webPort.value = Number(res.port)
      allowedHostsText.value = Array.isArray(res.allowed_hosts)
        ? res.allowed_hosts.join(', ')
        : hosts.join(', ')
      skipHostCheck.value = Boolean(res.skip_host_check)
      customBindMode.value = webBind.value !== '127.0.0.1' && webBind.value !== '0.0.0.0'
      if (res.restart_required) restartRequired.value = true
    }
    pushToast(t('system.webSaved'), 'ok')
  } catch (err) {
    if (revision === webConfigRevision && !daemonUnavailable.value) {
      webConfigError.value = translateApiError(err, t, 'system.webLoadFailed')
    }
  } finally {
    webConfigBusy.value = false
  }
}

async function toggleAutostart() {
  const next = !autostartInstalled.value
  busy.value = true
  try {
    await setAutostart(next)
    await stream.refreshStatus()
    pushToast(next ? t('common.enabled') : t('common.disabled'), 'ok')
  } catch (err) {
    pushToast(translateApiError(err, t, 'overview.actionFailed').message, 'error')
  } finally {
    busy.value = false
  }
}

async function toggleTray() {
  const next = !trayEnabled.value
  busy.value = true
  try {
    await setTrayEnabled(next)
    await stream.refreshStatus()
    pushToast(next ? t('common.enabled') : t('common.disabled'), 'ok')
  } catch (err) {
    pushToast(translateApiError(err, t, 'overview.actionFailed').message, 'error')
  } finally {
    busy.value = false
  }
}

async function handleReload() {
  busy.value = true
  try {
    await reloadDaemonConfig()
    await stream.refreshStatus()
    pushToast(t('system.reload'), 'ok')
  } catch (err) {
    pushToast(translateApiError(err, t, 'overview.actionFailed').message, 'error')
  } finally {
    busy.value = false
  }
}

async function handleStop() {
  stopConfirmOpen.value = false
  busy.value = true
  try {
    await stopDaemon()
    stream.markDaemonStopped?.()
    pushToast(t('system.stop'), 'ok')
  } catch (err) {
    pushToast(translateApiError(err, t, 'overview.actionFailed').message, 'error')
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <div class="k-stack">
    <div v-if="stream.streamState === 'offline'" class="k-alert k-alert--warn k-row k-row--between k-row--wrap" role="status">
      <span>{{ t('system.daemonOfflineHint') }}</span>
      <button type="button" class="k-btn k-btn--compact" @click="stream.reconnectDaemonStream?.()">
        <UiIcon name="refresh-cw" :size="16" />
        <span>{{ t('system.reconnect') }}</span>
      </button>
    </div>
    <div class="k-card k-card-body">
      <dl class="k-facts k-facts--split">
        <dt><UiIcon name="monitor" :size="16" class="k-fact-ico" /><span>{{ t('overview.device') }}</span></dt>
        <dd class="k-mono">{{ daemonDetails?.machine_name || '—' }}</dd>
        <dt><UiIcon name="server" :size="16" class="k-fact-ico" /><span>Kasumi</span></dt>
        <dd class="k-mono">{{ daemonDetails?.kasumi_version ? `v${daemonDetails.kasumi_version}` : '—' }}</dd>
        <dt><UiIcon name="clock" :size="16" class="k-fact-ico" /><span>{{ t('overview.uptime') }}</span></dt>
        <dd class="k-mono">{{ formatDuration(daemonDetails && (stream.liveUptimeSeconds ?? daemonDetails.uptime_seconds)) }}</dd>
        <dt><UiIcon name="globe" :size="16" class="k-fact-ico" /><span>PID / Web Port</span></dt>
        <dd class="k-mono">
          {{ daemonDetails?.pid ?? '—' }} ·
          {{ daemonUnavailable ? '—' : (activePort || daemonDetails?.web_port || daemonDetails?.ipc_port || '—') }}
        </dd>
        <dt><UiIcon name="cpu" :size="16" class="k-fact-ico" /><span>Pinned RAM</span></dt>
        <dd class="k-mono">
          {{ daemonDetails ? (daemonDetails.secure_pages_locked ? t('common.enabled') : 'best-effort') : '—' }}
        </dd>
      </dl>
    </div>

    <div
      v-if="daemonDetails?.autostart?.supported"
      class="k-card k-card-body k-row k-row--between k-row--wrap"
    >
      <div>
        <strong>{{ t('overview.autostart') }}</strong>
        <div class="k-faint k-text-sm">
          {{ daemonDetails.autostart.method || 'user session' }}
        </div>
      </div>
      <div class="k-row k-row--sm">
        <StatusBadge
          :state="autostartInstalled ? 'ok' : 'paused'"
          :label="t(autostartInstalled ? 'common.enabled' : 'common.disabled')"
        />
        <button
          type="button"
          class="k-btn k-btn--compact"
          :class="autostartInstalled ? '' : 'k-btn--primary'"
          :disabled="busy"
          @click="toggleAutostart"
        >
          {{ t(autostartInstalled ? 'system.autostartDisable' : 'system.autostartEnable') }}
        </button>
      </div>
    </div>

    <div
      v-if="daemonDetails"
      class="k-card k-card-body k-row k-row--between k-row--wrap"
      data-testid="system-tray-card"
    >
      <div>
        <strong>{{ t('system.trayTitle') }}</strong>
        <div class="k-faint k-text-sm">{{ traySubtitle }}</div>
      </div>
      <div class="k-row k-row--sm">
        <StatusBadge
          :state="trayEnabled ? 'ok' : 'paused'"
          :label="t(trayEnabled ? 'common.enabled' : 'common.disabled')"
        />
        <button
          type="button"
          class="k-btn k-btn--compact"
          :class="trayEnabled ? '' : 'k-btn--primary'"
          :disabled="busy"
          data-testid="system-tray-toggle"
          @click="toggleTray"
        >
          {{ t(trayEnabled ? 'system.trayDisable' : 'system.trayEnable') }}
        </button>
      </div>
    </div>

    <form class="k-card k-card-body k-stack" @submit.prevent="handleSaveWebConfig">
      <div class="k-row k-row--between k-row--wrap">
        <div>
          <strong>{{ t('system.webTitle') }}</strong>
          <div class="k-faint k-text-sm">{{ t('system.webSubtitle') }}</div>
        </div>
        <span v-if="webConfigReady && !daemonUnavailable" class="k-mono k-text-sm k-faint">
          {{ webBind }}:{{ webPort }}
        </span>
      </div>

      <ErrorBanner v-if="webConfigError" :error="webConfigError" fallback-key="system.webLoadFailed" compact />
      <div v-if="restartRequired" class="k-alert k-alert--warn" role="status">
        {{ t('system.webRestartNotice') }}
      </div>

      <div class="k-field">
        <span class="k-field-label">{{ t('system.webMode') }}</span>
        <div class="k-segmented k-listen-modes" role="group" :aria-label="t('system.webMode')">
          <button
            type="button"
            class="k-seg-btn"
            :class="{ 'k-seg-btn--active': listenMode === 'local' }"
            :aria-pressed="listenMode === 'local'"
            :disabled="webConfigDisabled"
            @click="selectListenMode('local')"
          >
            {{ t('system.webBindLocal') }}
          </button>
          <button
            type="button"
            class="k-seg-btn"
            :class="{ 'k-seg-btn--active': listenMode === 'all' }"
            :aria-pressed="listenMode === 'all'"
            :disabled="webConfigDisabled"
            @click="selectListenMode('all')"
          >
            {{ t('system.webBindAll') }}
          </button>
          <button
            type="button"
            class="k-seg-btn"
            :class="{ 'k-seg-btn--active': listenMode === 'custom' }"
            :aria-pressed="listenMode === 'custom'"
            :disabled="webConfigDisabled"
            @click="selectListenMode('custom')"
          >
            {{ t('system.webBindCustom') }}
          </button>
        </div>
      </div>

      <div class="k-grid-2">
        <label v-if="listenMode === 'custom'" class="k-field">
          <span class="k-field-label">{{ t('system.webBindAddress') }}</span>
          <input
            v-model="webBind"
            class="k-input k-mono"
            placeholder="0.0.0.0"
            :disabled="webConfigDisabled"
          />
        </label>
        <label class="k-field">
          <span class="k-field-label">{{ t('system.webPort') }}</span>
          <input
            v-model.number="webPort"
            type="number"
            min="0"
            max="65535"
            class="k-input k-mono"
            :disabled="webConfigDisabled"
          />
          <span class="k-field-hint">{{ t('system.webPortHint') }}</span>
        </label>
      </div>

      <label class="k-field">
        <span class="k-field-label">{{ t('system.webAllowedHosts') }}</span>
        <input
          v-model="allowedHostsText"
          class="k-input k-mono"
          placeholder="*.ts.net, kasumi.internal"
          :disabled="webConfigDisabled"
        />
        <span class="k-field-hint">{{ t('system.webAllowedHostsHint') }}</span>
      </label>

      <label class="k-row k-row--sm">
        <input v-model="skipHostCheck" type="checkbox" :disabled="webConfigDisabled" />
        <span>
          <span class="k-field-label">{{ t('system.webSkipHostCheck') }}</span>
          <span class="k-field-hint"> — {{ t('system.webSkipHostCheckHint') }}</span>
        </span>
      </label>

      <div class="k-row k-row--between">
        <span />
        <button type="submit" class="k-btn k-btn--primary k-btn--compact" :disabled="webConfigDisabled">
          {{ webConfigBusy ? t('common.loading') : t('system.webSave') }}
        </button>
      </div>
    </form>

    <div class="k-card k-card-body k-stack" data-testid="system-appearance-card">
      <div>
        <strong>{{ t('settings.appearanceTitle') }}</strong>
        <div class="k-faint k-text-sm">{{ t('settings.appearanceSubtitle') }}</div>
      </div>
      <div class="k-row k-row--between k-row--wrap">
        <span class="k-field-label">{{ t('theme.label') }}</span>
        <div class="k-segmented" role="group" :aria-label="t('theme.label')">
          <button
            type="button"
            class="k-seg-btn k-row k-row--sm"
            :class="{ 'k-seg-btn--active': theme === 'dark' }"
            :aria-pressed="theme === 'dark'"
            @click="setTheme('dark')"
          >
            <UiIcon name="moon" :size="15" />
            <span>{{ t('theme.dark') }}</span>
          </button>
          <button
            type="button"
            class="k-seg-btn k-row k-row--sm"
            :class="{ 'k-seg-btn--active': theme === 'light' }"
            :aria-pressed="theme === 'light'"
            @click="setTheme('light')"
          >
            <UiIcon name="sun" :size="15" />
            <span>{{ t('theme.light') }}</span>
          </button>
        </div>
      </div>
      <div class="k-field">
        <span class="k-field-label">
          {{ t('settings.defaultFolderColor') }} · {{ formatFolderColorLabel(folderColor, t) }}
        </span>
        <div class="k-color-swatches" role="group" :aria-label="t('settings.defaultFolderColor')">
          <button
            v-for="color in folderColors"
            :key="color"
            type="button"
            class="k-swatch-btn"
            :class="{ 'k-swatch-btn--active': folderColor === color }"
            :aria-pressed="folderColor === color"
            :data-folder-color="color"
            :title="formatFolderColorLabel(color, t)"
            @click="setFolderColor(color)"
          >
            <img :src="getFolderSwatchUrl(color)" alt="" class="k-swatch-img" decoding="async" />
          </button>
        </div>
      </div>
    </div>

    <div class="k-row k-row--between k-row--wrap">
      <button type="button" class="k-btn k-btn--compact" :disabled="busy || daemonUnavailable" @click="handleReload">
        <UiIcon name="refresh-cw" :size="16" />
        {{ t('system.reload') }}
      </button>
      <button
        type="button"
        class="k-btn k-btn--danger k-btn--compact"
        :disabled="busy || daemonUnavailable"
        @click="stopConfirmOpen = true"
      >
        <UiIcon name="power" :size="16" />
        {{ t('system.stop') }}
      </button>
    </div>

    <ConfirmModal
      :open="stopConfirmOpen"
      :title="t('system.stopConfirmTitle')"
      :message="t('system.stopConfirmBody')"
      :confirm-label="t('system.stop')"
      danger
      :busy="busy"
      @close="stopConfirmOpen = false"
      @confirm="handleStop"
    />
  </div>
</template>

<style scoped>
.k-listen-modes {
  flex-wrap: wrap;
}
.k-listen-modes .k-seg-btn {
  flex: 1 0 auto;
  max-inline-size: 100%;
  white-space: normal;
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
  filter: var(--k-icon-shadow);
}
</style>
