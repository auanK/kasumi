import { flushPromises, mount } from '@vue/test-utils'
import { afterEach, expect, it, vi } from 'vitest'
import { fetchDaemonLogs, fetchDaemonStatus } from '../entities/daemon/daemon.js'
import { getProfile, listProfiles } from '../entities/profile/profiles.js'
import { useDaemonStream } from '../entities/daemon/useDaemonStream.js'
import { clearProfiles, useProfiles } from '../entities/profile/useProfiles.js'
import HubView from '../pages/hub/HubView.vue'
import ProfileCard from '../pages/hub/ProfileCard.vue'
import ServicePanel from '../pages/hub/ServicePanel.vue'
import SystemLogsTab from '../widgets/system-dialog/SystemLogsTab.vue'

const stream = vi.hoisted(() => ({ events: null }))

vi.mock('vue-router', () => ({
  useRouter: () => ({ push: vi.fn(), replace: vi.fn() }),
  useRoute: () => ({ query: {}, params: {} }),
}))

vi.mock('../entities/daemon/daemon.js', () => ({
  fetchDaemonLogs: vi.fn().mockResolvedValue({ latest_seq: 0, events: [] }),
  fetchDaemonStatus: vi.fn().mockResolvedValue({ running: true, profiles: [] }),
  triggerSync: vi.fn(),
}))

vi.mock('../entities/profile/profiles.js', () => ({
  listProfiles: vi.fn().mockResolvedValue({ profiles: [] }),
  getProfile: vi.fn(),
}))

vi.mock('../shared/api/sse.js', () => ({
  connectEventStream(events) {
    stream.events = events
    return {
      close() {
        events.onStateChange?.('disconnected')
      },
    }
  },
}))

afterEach(() => {
  vi.useRealTimers()
  clearProfiles()
  useDaemonStream().stopDaemonStream(true)
  vi.clearAllMocks()
})

it('keeps live events after a log refresh and labels activity by outcome', async () => {
  let resolveSnapshot
  fetchDaemonLogs.mockReturnValueOnce(new Promise((resolve) => {
    resolveSnapshot = resolve
  }))
  const daemon = useDaemonStream()
  daemon.startDaemonStream()
  stream.events.onLog({ seq: 12, kind: 'sync_completed', detail: 'Synced report.txt', profile_name: 'docs' })
  stream.events.onLog({ seq: 13, kind: 'fast_noop', detail: 'Unchanged remote', profile_name: 'docs' })
  resolveSnapshot({ latest_seq: 11, events: [{ seq: 11, kind: 'started', detail: 'daemon engine started' }] })
  await flushPromises()

  expect(daemon.logs.map((event) => event.seq)).toEqual([11, 12, 13])
  const panel = mount(ServicePanel)
  expect(panel.text()).toContain('Service started')
  expect(panel.text()).toContain('Synchronization completed')
  expect(panel.get('[data-tone="unchanged"]').text()).toContain('No changes')
  expect(panel.get('[data-tone="success"]').text()).toContain('Synchronization completed')
  expect(panel.text()).not.toContain('Unchanged remote')

  const logs = mount(SystemLogsTab)
  expect(logs.find('.k-search-wrap > .k-search-icon').exists()).toBe(true)
  expect(logs.text()).not.toContain('Unchanged remote')
  await logs.get('input[type=checkbox]').setValue(true)
  expect(logs.text()).toContain('Unchanged remote')
  expect(logs.text()).toContain('Synced report.txt')
  panel.unmount()
  logs.unmount()
})

it('keeps the newer live profile state when a status request finishes late', async () => {
  let resolveStatus
  fetchDaemonStatus.mockReturnValueOnce(new Promise((resolve) => { resolveStatus = resolve }))
  const daemon = useDaemonStream()
  daemon.startDaemonStream()
  stream.events.onStatus({ profiles: [{ name: 'work', state: 'idle' }] })
  resolveStatus({ kasumi_version: '0.1.0', profiles: [{ name: 'work', state: 'running_sync' }] })
  await flushPromises()
  expect(daemon.daemonStatus.profiles[0].state).toBe('idle')
  expect(daemon.daemonStatus.kasumi_version).toBe('0.1.0')
})

it('uses one shared status load, renders profiles before status finishes, reuses Hub cache, and recovers status when SSE reconnects', async () => {
  vi.useFakeTimers()
  let resolveStatus
  fetchDaemonStatus.mockReturnValueOnce(new Promise((resolve) => { resolveStatus = resolve }))
  listProfiles.mockResolvedValueOnce({
    profiles: [{ name: 'docs', local_dir: '/docs', remote_dir: 'remote:docs', key_storage: 'file', state: 'ready' }],
  })

  const daemon = useDaemonStream()
  daemon.startDaemonStream()
  const { refreshProfiles, profiles, loaded } = useProfiles()
  await refreshProfiles()

  // Profiles arrived immediately while /v1/status is still pending, and only 1 /v1/status call fired.
  expect(loaded.value).toBe(true)
  expect(profiles.value).toHaveLength(1)
  expect(fetchDaemonStatus).toHaveBeenCalledTimes(1)

  resolveStatus({ running: true, profiles: [{ name: 'docs', state: 'idle' }] })
  await flushPromises()
  expect(fetchDaemonStatus).toHaveBeenCalledTimes(1)

  // Mounting and remounting HubView reuses loaded profiles without extra HTTP fetches.
  const hubStubs = { RouterLink: { template: '<a><slot /></a>' }, SystemModal: true, PreviewChangesModal: true, CreateProfileWizardModal: true, UnlockModal: true }
  const hub1 = mount(HubView, { global: { stubs: hubStubs } })
  await flushPromises()
  expect(hub1.text()).toContain('docs')
  expect(listProfiles).toHaveBeenCalledTimes(1)
  hub1.unmount()

  const hub2 = mount(HubView, { global: { stubs: hubStubs } })
  await flushPromises()
  expect(listProfiles).toHaveBeenCalledTimes(1)
  hub2.unmount()

  // When SSE disconnects/reconnects, fallback status polling kicks in and stops once connected.
  fetchDaemonStatus.mockResolvedValue({ running: true, profiles: [{ name: 'docs', state: 'idle' }] })
  stream.events.onStateChange('reconnecting')
  await flushPromises()
  const afterReconnectCount = fetchDaemonStatus.mock.calls.length
  expect(afterReconnectCount).toBeGreaterThanOrEqual(2)
  await vi.advanceTimersByTimeAsync(5100)
  expect(fetchDaemonStatus.mock.calls.length).toBeGreaterThan(afterReconnectCount)
  const beforeConnected = fetchDaemonStatus.mock.calls.length
  stream.events.onStateChange('connected')
  await vi.advanceTimersByTimeAsync(10000)
  expect(fetchDaemonStatus.mock.calls.length).toBe(beforeConnected + 1)
})

it('refreshes process details when the daemon comes back and ignores the old status request', async () => {
  const daemon = useDaemonStream()
  const oldStatus = { running: true, pid: 101, web_port: 3138, profiles: [] }
  fetchDaemonStatus.mockResolvedValueOnce(oldStatus)
  daemon.startDaemonStream()
  await flushPromises()
  stream.events.onStateChange('offline')
  expect(daemon.daemonStatus.running).toBe(false)

  let resolveOldStatus
  fetchDaemonStatus
    .mockImplementationOnce(() => new Promise((resolve) => { resolveOldStatus = resolve }))
    .mockResolvedValueOnce({ running: true, pid: 202, web_port: 3140, profiles: [] })
  const previousRefresh = daemon.refreshStatus()
  stream.events.onStateChange('connected')
  stream.events.onStatus({ daemon_instance: 'second', uptime_seconds: 1, profiles: [] })
  await flushPromises()
  resolveOldStatus(oldStatus)
  await previousRefresh
  expect(daemon.daemonStatus).toMatchObject({ running: true, pid: 202, web_port: 3140 })
})

it('refreshes profile activity when external CLI lock releases via SSE', async () => {
  listProfiles.mockResolvedValueOnce({
    profiles: [
      {
        name: 'Documents',
        local_dir: '/docs',
        remote_dir: 'remote:docs',
        key_storage: 'file',
        state: 'ready',
        activity: { last_complete_sync: { status: 'succeeded', finished_at: 1000, duration_ms: 500 } },
      },
    ],
  })
  getProfile.mockResolvedValueOnce({
    name: 'Documents',
    state: 'ready',
    problem: 'none',
    activity: { last_complete_sync: { status: 'succeeded', finished_at: 2000, duration_ms: 1900 } },
  })

  const daemon = useDaemonStream()
  daemon.startDaemonStream()
  const { refreshProfiles, profiles } = useProfiles()
  await refreshProfiles()

  stream.events.onStatus({
    profiles: [{ name: 'Documents', state: 'idle', busy: true, active_operation: 'external' }],
  })
  await flushPromises()
  expect(getProfile).not.toHaveBeenCalled()

  stream.events.onStatus({
    profiles: [{ name: 'Documents', state: 'idle', busy: false, active_operation: '' }],
  })
  await flushPromises()
  expect(getProfile).toHaveBeenCalledWith('Documents')
  expect(profiles.value[0].activity.last_complete_sync.duration_ms).toBe(1900)
})

it('does not start a fallback polling loop when stopDaemonStream disconnects', async () => {
  vi.useFakeTimers()
  const ds = useDaemonStream()
  ds.startDaemonStream()
  await flushPromises()
  fetchDaemonStatus.mockClear()

  ds.stopDaemonStream(true)
  await flushPromises()
  expect(ds.streamState).toBe('disconnected')
  expect(fetchDaemonStatus).not.toHaveBeenCalled()

  await vi.advanceTimersByTimeAsync(15000)
  expect(fetchDaemonStatus).not.toHaveBeenCalled()
})

it('starts HubView with all profiles collapsed by default and toggles on user click', async () => {
  listProfiles.mockResolvedValueOnce({
    profiles: [
      { name: 'alpha', local_dir: '/alpha', remote_dir: 'remote:alpha', key_storage: 'file', state: 'ready' },
      { name: 'beta', local_dir: '/beta', remote_dir: 'remote:beta', key_storage: 'file', state: 'ready' },
    ],
  })
  fetchDaemonStatus.mockResolvedValueOnce({
    running: true,
    profiles: [
      { name: 'alpha', state: 'idle' },
      { name: 'beta', state: 'idle' },
    ],
  })

  const { refreshProfiles } = useProfiles()
  await refreshProfiles()

  const hubStubs = { RouterLink: { template: '<a><slot /></a>' }, SystemModal: true, PreviewChangesModal: true, CreateProfileWizardModal: true, UnlockModal: true }
  const hub = mount(HubView, { global: { stubs: hubStubs } })
  await flushPromises()

  const cards = hub.findAllComponents(ProfileCard)
  expect(cards).toHaveLength(2)
  expect(cards[0].props('expanded')).toBe(false)
  expect(cards[1].props('expanded')).toBe(false)

  await cards[0].vm.$emit('toggle', 'alpha')
  expect(cards[0].props('expanded')).toBe(true)
  expect(cards[1].props('expanded')).toBe(false)

  await cards[0].vm.$emit('toggle', 'alpha')
  expect(cards[0].props('expanded')).toBe(false)
  expect(cards[1].props('expanded')).toBe(false)

  hub.unmount()
})

it('ignores stale log responses and SSE callbacks after stopDaemonStream across restarts', async () => {
  let resolveOldLogs
  let resolveNewLogs
  fetchDaemonLogs
    .mockReturnValueOnce(new Promise((resolve) => { resolveOldLogs = resolve }))
    .mockReturnValueOnce(new Promise((resolve) => { resolveNewLogs = resolve }))

  const daemon = useDaemonStream()
  daemon.startDaemonStream()
  const oldStream = stream.events

  daemon.stopDaemonStream(true)
  expect(daemon.logs).toEqual([])

  // Old stream callbacks and old log response finishing while stopped must be ignored
  oldStream.onLog({ seq: 90, kind: 'sync_completed', detail: 'stale stopped event', profile_name: 'docs' })
  oldStream.onStatus({ running: true, profiles: [{ name: 'docs', state: 'idle' }] })
  resolveOldLogs({ latest_seq: 1, events: [{ seq: 1, kind: 'started', detail: 'stale stopped snapshot' }] })
  await flushPromises()
  expect(daemon.logs).toEqual([])
  expect(daemon.daemonStatus).toBeNull()

  // Restart a new session, then let an earlier session's delayed fetchDaemonLogs resolve
  let resolveSecondOldLogs
  fetchDaemonLogs.mockReturnValueOnce(new Promise((resolve) => { resolveSecondOldLogs = resolve }))
  daemon.startDaemonStream()
  await flushPromises()
  resolveNewLogs({ latest_seq: 10, events: [{ seq: 10, kind: 'started', detail: 'session 2 start' }] })
  await flushPromises()
  expect(daemon.logs.map((e) => e.detail)).toEqual(['session 2 start'])

  // Trigger a manual refreshLogs then restart before it settles -> stale response ignored
  const staleManual = daemon.refreshLogs({ lines: 10, full: true })
  daemon.stopDaemonStream(true)
  fetchDaemonLogs.mockResolvedValueOnce({
    latest_seq: 20,
    events: [{ seq: 20, kind: 'started', detail: 'session 3 fresh' }],
  })
  daemon.startDaemonStream()
  await flushPromises()
  resolveSecondOldLogs({ latest_seq: 15, events: [{ seq: 15, kind: 'started', detail: 'old manual refresh' }] })
  await staleManual
  await flushPromises()

  expect(daemon.logs.map((e) => e.detail)).toEqual(['session 3 fresh'])
})

it('ignores out-of-order getProfile responses and clears stale detail refreshes', async () => {
  listProfiles.mockResolvedValueOnce({
    profiles: [
      {
        name: 'Documents',
        local_dir: '/docs',
        remote_dir: 'remote:docs',
        key_storage: 'file',
        state: 'ready',
        problem: 'none',
        activity: { last_complete_sync: { status: 'succeeded', finished_at: 1000, duration_ms: 100 } },
      },
    ],
  })

  let resolveFirst
  let resolveSecond
  getProfile
    .mockReturnValueOnce(new Promise((resolve) => { resolveFirst = resolve }))
    .mockReturnValueOnce(new Promise((resolve) => { resolveSecond = resolve }))

  const daemon = useDaemonStream()
  daemon.startDaemonStream()
  const { refreshProfiles, profiles } = useProfiles()
  await refreshProfiles()

  // Seed initial previous snapshot
  stream.events.onStatus({
    profiles: [{ name: 'Documents', state: 'running_sync', busy: true, last_sync_finished_at: 1000 }],
  })
  await flushPromises()

  // Completion #1 triggers getProfile #1
  stream.events.onStatus({
    profiles: [{ name: 'Documents', state: 'idle', busy: false, last_sync_finished_at: 2000 }],
  })
  await flushPromises()

  // Completion #2 triggers getProfile #2
  stream.events.onStatus({
    profiles: [{ name: 'Documents', state: 'idle', busy: false, last_sync_finished_at: 3000 }],
  })
  await flushPromises()
  expect(getProfile).toHaveBeenCalledTimes(2)

  // Newer response (#2) resolves first, older response (#1) resolves late
  resolveSecond({
    name: 'Documents',
    state: 'ready',
    problem: 'none',
    activity: { last_complete_sync: { status: 'succeeded', finished_at: 3000, duration_ms: 2500 } },
  })
  await flushPromises()
  expect(profiles.value[0].activity.last_complete_sync.duration_ms).toBe(2500)

  resolveFirst({
    name: 'Documents',
    state: 'warning',
    problem: 'stale_error',
    activity: { last_complete_sync: { status: 'failed', finished_at: 2000, duration_ms: 500 } },
  })
  await flushPromises()
  expect(profiles.value[0].activity.last_complete_sync.duration_ms).toBe(2500)
  expect(profiles.value[0].state).toBe('ready')
  expect(profiles.value[0].problem).toBe('none')

  // Stale request across clearProfiles/refreshProfiles is also ignored
  let resolveThird
  getProfile.mockReturnValueOnce(new Promise((resolve) => { resolveThird = resolve }))
  stream.events.onStatus({
    profiles: [{ name: 'Documents', state: 'idle', busy: false, last_sync_finished_at: 4000 }],
  })
  await flushPromises()

  clearProfiles()
  listProfiles.mockResolvedValueOnce({
    profiles: [
      {
        name: 'Documents',
        local_dir: '/docs',
        remote_dir: 'remote:docs',
        key_storage: 'file',
        state: 'ready',
        problem: 'none',
        activity: { last_complete_sync: { status: 'succeeded', finished_at: 5000, duration_ms: 99 } },
      },
    ],
  })
  await refreshProfiles()
  resolveThird({
    name: 'Documents',
    state: 'error',
    problem: 'old_generation',
    activity: { last_complete_sync: { status: 'failed', finished_at: 4000, duration_ms: 777 } },
  })
  await flushPromises()
  expect(profiles.value[0].activity.last_complete_sync.duration_ms).toBe(99)
  expect(profiles.value[0].state).toBe('ready')
})

it('QA-38 & QA-47: formats skipped_local_path with warning tone and clears uptime on offline/stop', async () => {
  const daemon = useDaemonStream()
  daemon.startDaemonStream()
  stream.events.onStateChange('connected')
  stream.events.onStatus({ running: true, uptime_seconds: 120, profiles: [] })
  stream.events.onLog({ seq: 5, kind: 'skipped_local_path', detail: 'bad/pipe', profile_name: 'docs' })
  await flushPromises()

  const panel = mount(ServicePanel)
  expect(panel.get('[data-tone="warning"]').text()).toContain('Skipped path during scan: bad/pipe')
  expect(daemon.liveUptimeSeconds).toBeGreaterThanOrEqual(120)

  daemon.markDaemonStopped()
  await flushPromises()
  expect(daemon.streamState).toBe('offline')
  expect(daemon.liveUptimeSeconds).toBeNull()
  expect(panel.text()).toContain('Reconnect')
  panel.unmount()
})
