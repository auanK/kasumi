import { flushPromises, mount } from '@vue/test-utils'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { nextTick } from 'vue'
import ProfileCard from '../pages/hub/ProfileCard.vue'
import ServicePanel from '../pages/hub/ServicePanel.vue'
import CreateProfileWizardModal from '../features/create-profile/CreateProfileWizardModal.vue'
import ProfileOverview from '../widgets/profile-overview/ProfileOverview.vue'
import WorkspaceTopbar from '../pages/profile-workspace/WorkspaceTopbar.vue'
import PreviewChangesModal from '../features/sync-preview/PreviewChangesModal.vue'
import TextDiffViewer from '../shared/ui/TextDiffViewer.vue'
import QuickActionsCard from '../widgets/profile-maintenance/QuickActionsCard.vue'
import MaintenanceTab from '../widgets/profile-maintenance/MaintenanceTab.vue'
import FilesTab from '../widgets/file-explorer/FilesTab.vue'
import { startPreviewJob } from '../features/sync-preview/api.js'
import { fetchJob, startMaintenanceJob } from '../entities/job/maintenance.js'
import {
  buildLocalThumbnailUrl,
  buildRemoteThumbnailUrl,
  cachedLocalTree,
  cachedRemoteReading,
  cachedRemoteTree,
  clearSavedRemoteThumbnails,
  fetchLocalTree,
  fetchRemoteCommits,
  fetchRemoteHealth,
  fetchRemoteSummary,
  fetchRemoteTree,
  fetchRemoteWriters,
  getSavedRemoteThumbnail,
  saveRemoteThumbnail,
} from '../entities/inspection/remote.js'
import { useDaemonStream } from '../entities/daemon/useDaemonStream.js'
import { formatTimestamp } from '../shared/lib/format.js'

vi.mock('../features/sync-preview/api.js', () => ({ startPreviewJob: vi.fn() }))

vi.mock('../entities/job/maintenance.js', () => ({
  fetchJob: vi.fn(),
  startMaintenanceJob: vi.fn(),
}))

vi.mock('../entities/inspection/remote.js', async (importOriginal) => {
  const actual = await importOriginal()
  return {
    ...actual,
    buildLocalThumbnailUrl: vi.fn((profile, path, size = 160) => `/v1/local/${profile}/thumbnail?path=${path}&size=${size}`),
    buildRemoteThumbnailUrl: vi.fn((profile, { path, hash, commit, size = 160 } = {}) =>
      hash ? `/v1/remote/${profile}/thumbnail?path=${path}&hash=${hash}${commit ? `&commit=${commit}` : ''}&size=${size}` : ''),
    cachedLocalTree: vi.fn(),
    cachedRemoteReading: vi.fn(),
    cachedRemoteTree: vi.fn(),
    clearSavedRemoteThumbnails: vi.fn(),
    fetchRemoteHealth: vi.fn(),
    fetchRemoteSummary: vi.fn(),
    fetchRemoteTree: vi.fn(),
    fetchLocalTree: vi.fn().mockResolvedValue({ entries: [] }),
    fetchRemoteCommits: vi.fn(),
    fetchRemoteWriters: vi.fn().mockResolvedValue({
      writers: [{ identifier: 'writer-a' }],
      barriers: [{ identifier: 'barrier-a' }],
    }),
    getSavedRemoteThumbnail: vi.fn(() => ''),
    saveRemoteThumbnail: vi.fn(),
  }
})

vi.mock('vue-router', () => ({
  useRouter: () => ({ push: vi.fn(), replace: vi.fn() }),
}))

vi.mock('../entities/profile/profiles.js', async (importOriginal) => {
  const actual = await importOriginal()
  return {
    ...actual,
    listRcloneRemotes: vi.fn().mockResolvedValue({ remotes: ['gdrive'] }),
  }
})

describe('Hub & Workspace components', () => {
  afterEach(() => vi.useRealTimers())

  it('keeps progress in the profile row until the user manually opens the details', async () => {
    const profile = {
      name: 'docs',
      local_dir: '/home/user/docs',
      remote_dir: 'gdrive:kasumi/docs',
      key_storage: 'vault',
      paused: false,
      activity: { accepted_commit: { created_at: 1700000000, machine_name: 'Karyl' } },
    }
    const wrapper = mount(ProfileCard, {
      props: {
        profile,
        daemonState: {
          state: 'running_sync',
          sync_phase: 'applying',
          active_stage: 'uploading',
          active_bytes: 512,
          active_total_bytes: 1024,
          active_bytes_per_second: 256,
          sync_applied_items: 3,
          sync_total_items: 15,
        },
      },
    })

    expect(wrapper.text()).toContain('docs')
    expect(wrapper.find('progress').exists()).toBe(false)
    expect(wrapper.find('.k-sync-steps').exists()).toBe(false)
    expect(wrapper.get('.k-profile-state').text()).toContain('Uploading')
    expect(wrapper.get('.k-profile-count').text()).toBe('· 20%')
    expect(wrapper.text()).not.toContain('256 B/s')
    expect(wrapper.text()).not.toContain(profile.local_dir)
    const summary = wrapper.find('button[aria-expanded]')
    expect(summary.attributes('aria-expanded')).toBe('false')
    expect(summary.attributes('style')).toContain('--k-profile-progress: 20%')
    await wrapper.setProps({ daemonState: { ...wrapper.props('daemonState'), active_bytes: 0 } })
    expect(wrapper.get('.k-profile-count').text()).toBe('· 20%')
    await wrapper.setProps({ daemonState: { ...wrapper.props('daemonState'), active_bytes: 512 } })
    await summary.trigger('click')
    expect(wrapper.emitted('toggle')).toEqual([['docs']])
    await wrapper.setProps({ expanded: true })
    expect(summary.attributes('aria-expanded')).toBe('true')
    expect(wrapper.text()).toContain(profile.local_dir)
    expect(wrapper.text()).toContain(profile.remote_dir)
    expect(wrapper.get('.k-profile-activity-detail').text()).toContain('256 B/s')
    expect(wrapper.get('.k-profile-activity-detail').text()).toContain('15 changes')
    expect(wrapper.get('.k-fact-note--inline').text()).toBe('· Karyl')
    expect(wrapper.find('.k-sync-progress').exists()).toBe(false)
    expect(wrapper.get('.k-path.k-truncate').attributes('title')).toBe(profile.local_dir)
    const technical = wrapper.get('footer .k-profile-technical-toggle')
    expect(technical.attributes('aria-expanded')).toBe('false')
    const technicalContent = wrapper.get('[id="' + technical.attributes('aria-controls') + '"]')
    expect(technicalContent.element.style.display).toBe('none')
    await technical.trigger('click')
    expect(technical.attributes('aria-expanded')).toBe('true')
    expect(technicalContent.element.style.display).not.toBe('none')
    const buttons = wrapper.findAll('footer button')
    expect(buttons.find((button) => button.text() === 'Preview changes').element.disabled).toBe(true)
    await wrapper.setProps({ daemonState: { state: 'idle' } })
    await buttons.find((button) => button.text() === 'Preview changes').trigger('click')
    expect(wrapper.emitted('preview')[0][0].name).toBe('docs')
    await buttons.find((button) => button.text() === 'Edit profile').trigger('click')
    expect(wrapper.emitted('edit')[0][0].name).toBe('docs')
  })

  it('shows a phase or item count without drawing a percentage for unknown totals', async () => {
    const wrapper = mount(ProfileCard, {
      props: {
        profile: { name: 'docs' },
        daemonState: { state: 'running_sync', sync_phase: 'observing', active_bytes: 512, active_total_bytes: 1024 },
      },
    })
    const summary = wrapper.get('[aria-expanded]')
    expect(summary.text()).toContain('Observe')
    expect(summary.find('.k-profile-count').exists()).toBe(false)
    expect(summary.attributes('style')).toBeUndefined()
    await wrapper.setProps({
      daemonState: { state: 'running_sync', sync_phase: 'applying', sync_total_items: 15, sync_applied_items: 0 },
    })
    expect(summary.get('.k-profile-count').text()).toBe('· 0%')
    expect(summary.attributes('aria-expanded')).toBe('false')
    expect(summary.attributes('style')).toContain('--k-profile-progress: 0%')
    expect(wrapper.find('.k-profile-body').exists()).toBe(false)
    wrapper.unmount()
  })

  it('presents the async preview as planned file operations', async () => {
    vi.useFakeTimers()
    startPreviewJob.mockResolvedValue({ id: 7, state: 'running' })
    fetchJob.mockResolvedValue({ id: 7, state: 'completed', result: {
      upload_bytes: 1024,
      download_bytes: 0,
      items: [{ path: 'report.txt', action: 'upload', alternative_path: '', size: 1024 }],
    } })
    const wrapper = mount(PreviewChangesModal, { props: { profile: 'docs' }, global: { stubs: { Teleport: true } } })
    await flushPromises()
    await vi.advanceTimersByTimeAsync(500)
    expect(startPreviewJob).toHaveBeenCalledWith('docs', expect.any(AbortSignal))
    expect(fetchJob).toHaveBeenCalledWith(7, expect.any(AbortSignal))
    expect(wrapper.find('tbody').text()).toContain('report.txt')
    expect(wrapper.find('tbody').text()).toContain('Upload')
    wrapper.unmount()
  })

  it('sends the selected barrier identifier only after explicit confirmation', async () => {
    startMaintenanceJob.mockResolvedValue({ id: 8, state: 'running' })
    const wrapper = mount(QuickActionsCard, { props: { profile: 'docs' }, global: { stubs: { Teleport: true } } })
    await wrapper.findAll('button').find((button) => button.text() === 'Inspect remote markers').trigger('click')
    await flushPromises()
    await wrapper.findAll('select').at(-1).setValue('barrier-a')
    await wrapper.findAll('button').find((button) => button.text() === 'Remove barrier').trigger('click')
    expect(startMaintenanceJob).not.toHaveBeenCalled()
    await wrapper.findAll('[role="dialog"] button').find((button) => button.text() === 'Confirm').trigger('click')
    expect(startMaintenanceJob).toHaveBeenCalledWith('docs', 'remove-barrier', {
      barrier_id: 'barrier-a', confirm_abandoned: true,
    })
    wrapper.unmount()
  })

  it('shows maintenance immediately and only queries storage when requested', async () => {
    startMaintenanceJob.mockClear().mockResolvedValue({ id: 9, state: 'running' })
    let finishSummary
    fetchRemoteSummary.mockReturnValueOnce(new Promise((resolve) => {
      finishSummary = resolve
    }))
    fetchRemoteHealth.mockResolvedValueOnce({ state: 'healthy' })

    const wrapper = mount(MaintenanceTab, {
      props: { profile: 'docs' },
      global: { stubs: { Teleport: true } },
    })
    await nextTick()
    const simulateCleanup = wrapper.findAll('button').find((button) => button.text() === 'Simulate')
    expect(simulateCleanup.element.disabled).toBe(false)
    expect(fetchRemoteSummary).not.toHaveBeenCalled()
    expect(fetchRemoteHealth).not.toHaveBeenCalled()
    await wrapper.findAll('button').find((button) => button.text() === 'Measure space').trigger('click')
    expect(simulateCleanup.element.disabled).toBe(false)
    finishSummary({ space_usage: {} })
    await flushPromises()
    expect(fetchRemoteHealth).not.toHaveBeenCalled()
    expect(simulateCleanup.element.disabled).toBe(false)
    await wrapper.findAll('button').find((button) => button.text() === 'Check health').trigger('click')
    await flushPromises()
    expect(fetchRemoteHealth).toHaveBeenCalledWith('docs', expect.any(AbortSignal), { refresh: true })
    expect(simulateCleanup.element.disabled).toBe(false)
    await simulateCleanup.trigger('click')
    await flushPromises()
    expect(startMaintenanceJob).toHaveBeenCalledWith('docs', 'gc', { dry_run: true })
    expect(simulateCleanup.element.disabled).toBe(true)
    wrapper.unmount()
  })

  it('shows the local reference and opens older snapshots in the same folder', async () => {
    const commitTime = 1760000000
    fetchLocalTree.mockResolvedValueOnce({ commit_id: 'synced-ref', created_at: commitTime, height: 3, entries: [{ path: 'work/local.txt', type: 'file', size: 5 }] })
    fetchRemoteTree.mockClear()
      .mockResolvedValueOnce({ commit_id: 'earlier', created_at: commitTime, height: 2, entries: [{ path: 'work/old.txt', type: 'file', size: 5 }] })
      .mockResolvedValueOnce({ commit_id: 'latest', created_at: commitTime + 100, height: 3, entries: [{ path: 'work/new.txt', type: 'file', size: 5 }] })
    fetchRemoteCommits.mockResolvedValueOnce({ commits: [{ commit_id: 'earlier', created_at: commitTime, height: 2 }] })
    const wrapper = mount(FilesTab, { props: { profile: 'docs' }, global: {
      stubs: { FilePreviewPane: true, RestoreModal: true, Teleport: true },
    } })
    await flushPromises()
    expect(wrapper.get('.k-snapshot-context').text()).toContain('Latest snapshot')
    expect(wrapper.get('.k-snapshot-context').text()).toContain('synced-ref')
    expect(wrapper.get('.k-snapshot-context').text()).toContain(formatTimestamp(commitTime))
    expect(fetchRemoteCommits).not.toHaveBeenCalled()
    expect(fetchRemoteTree).not.toHaveBeenCalled()
    await wrapper.get('.k-folder-tree button[title="work"]').trigger('click')
    const snapshotButton = wrapper.get('button[aria-haspopup="dialog"]')
    await snapshotButton.trigger('click')
    await flushPromises()
    expect(fetchRemoteCommits).toHaveBeenCalledWith('docs', expect.any(AbortSignal))
    await wrapper.get('[role="dialog"] code[title="earlier"]').trigger('click')
    await flushPromises()
    expect(fetchRemoteTree).toHaveBeenCalledWith('docs', { commit: 'earlier', refresh: false, signal: expect.any(AbortSignal) })
    expect(wrapper.get('.k-explorer-path [aria-current="location"]').text()).toBe('work')
    expect(wrapper.text()).toContain('old.txt')
    expect(wrapper.get('.k-snapshot-context').text()).toContain('Snapshot in use')
    expect(wrapper.get('.k-snapshot-context').text()).toContain('earlier')
    expect(wrapper.get('.k-snapshot-context').text()).toContain(formatTimestamp(commitTime))
    fetchRemoteCommits.mockResolvedValueOnce({ commits: [{ commit_id: 'earlier', created_at: commitTime, height: 2 }] })
    await snapshotButton.trigger('click')
    await wrapper.get('[role="dialog"] button.k-list-row').trigger('click')
    await flushPromises()
    expect(fetchRemoteTree).toHaveBeenLastCalledWith('docs', { commit: undefined, refresh: false, signal: expect.any(AbortSignal) })
    expect(wrapper.text()).toContain('new.txt')
    wrapper.unmount()
  })

  it('keeps the file listing available and disables maintenance until the sync finishes', async () => {
    const stream = useDaemonStream()
    stream.daemonStatus = { profiles: [{ name: 'docs', state: 'running_sync' }] }
    fetchLocalTree.mockClear().mockResolvedValue({ entries: [{ path: 'folder/file.txt', type: 'file', size: 5 }] })
    fetchRemoteTree.mockClear()
    const files = mount(FilesTab, { props: { profile: 'docs', locked: true }, global: {
      stubs: { FilePreviewPane: true, RestoreModal: true },
    } })
    const maintenance = mount(MaintenanceTab, { props: { profile: 'docs' } })
    const run = maintenance.findAll('button').find((button) => button.text() === 'Simulate')
    try {
      await flushPromises()
      expect(files.findAll('button').find((button) => button.text() === 'Vault').element.disabled).toBe(true)
      expect(files.get('button[aria-haspopup="dialog"]').element.disabled).toBe(true)
      expect(files.get('.k-folder-contents button[title="folder"]').exists()).toBe(true)
      expect(maintenance.text()).toContain('Syncing now')
      expect(run.element.disabled).toBe(true)
      expect(fetchRemoteTree).not.toHaveBeenCalled()
      stream.daemonStatus = { profiles: [{ name: 'docs', state: 'idle' }] }
      await flushPromises()
      expect(run.element.disabled).toBe(false)
      await files.get('.k-folder-tree button[title="folder"]').trigger('click')
      expect(files.get('.k-explorer-path [aria-current="location"]').text()).toBe('folder')
      const icons = files.findAll('button').find((button) => button.text() === 'Medium icons')
      await icons.trigger('click')
      expect(files.find('.k-explorer-icons button[title="folder/file.txt"]').exists()).toBe(true)
      stream.daemonStatus = { profiles: [{ name: 'docs', state: 'running_sync' }] }
      await nextTick()
      expect(files.find('.k-explorer-icons button[title="folder/file.txt"]').exists()).toBe(true)
      expect(fetchLocalTree).toHaveBeenCalledTimes(2)
      expect(fetchRemoteTree).not.toHaveBeenCalled()
    } finally {
      files.unmount()
      maintenance.unmount()
      stream.daemonStatus = null
      localStorage.removeItem('kasumi.files.view.v1')
    }
  })

  it('opens folders with a single click and keeps folder navigation local', async () => {
    fetchLocalTree.mockClear().mockResolvedValue({ entries: [
      { path: 'work/2026/report.txt', type: 'file' },
      { path: 'personal/report.txt', type: 'file' },
      { path: 'empty', type: 'directory' },
    ] })
    const wrapper = mount(FilesTab, { props: { profile: 'docs' }, global: {
      stubs: { FilePreviewPane: true, RestoreModal: true },
    } })
    try {
      await flushPromises()
      const folder = () => wrapper.get('.k-folder-contents button[title="work"]')
      const location = () => wrapper.get('.k-explorer-path [aria-current="location"]').text()
      await folder().trigger('click', { detail: 1 })
      expect(location()).toBe('work')
      await wrapper.get('input[type="search"]').setValue('report')
      expect(wrapper.find('.k-folder-contents button[title="work/2026/report.txt"]').exists()).toBe(true)
      expect(wrapper.find('.k-folder-contents button[title="personal/report.txt"]').exists()).toBe(false)
      await wrapper.get('button[aria-label="Back"]').trigger('click')
      expect(location()).toBe('Root')
      expect(wrapper.get('input[type="search"]').element.value).toBe('')
      await wrapper.get('button[aria-label="Forward"]').trigger('click')
      expect(location()).toBe('work')
      await wrapper.get('.k-folder-tree button[title="work/2026"]').trigger('click')
      expect(location()).toBe('2026')
      await wrapper.get('button[aria-label="Up one folder"]').trigger('click')
      expect(location()).toBe('work')
      expect(fetchLocalTree).toHaveBeenCalledTimes(1)
      expect(wrapper.emitted('update:folder').at(-1)).toEqual(['work'])
    } finally {
      wrapper.unmount()
    }
  })

  it('guides user through 2-step profile wizard before submitting', async () => {
    const wrapper = mount(CreateProfileWizardModal, {
      props: { open: true },
      global: { stubs: { Teleport: true } },
    })

    const nextBtn = wrapper.find('[data-testid="wizard-next"]')
    expect(nextBtn.element.disabled).toBe(true)

    await wrapper.find('[data-testid="wizard-name"]').setValue('photos')
    await wrapper.find('[data-testid="wizard-local"]').setValue('/home/user/Photos')
    await wrapper.find('[data-testid="wizard-remote"]').setValue('gdrive:kasumi/photos')
    await nextTick()

    expect(wrapper.find('[data-testid="wizard-next"]').element.disabled).toBe(false)
    await wrapper.find('[data-testid="wizard-next"]').trigger('click')
    await nextTick()

    expect(wrapper.find('#wizard-create-form').exists()).toBe(true)
    const watchOption = wrapper.findAll('label').find(label => label.text().includes('Watch local folder automatically'))
    expect(watchOption.find('input').element.checked).toBe(true)
    await watchOption.find('input').setValue(false)
    expect(watchOption.find('input').element.checked).toBe(false)
  })

  it('renders WorkspaceTopbar tabs cleanly and emits tab selection', async () => {
    const wrapper = mount(WorkspaceTopbar, {
      props: {
        profileName: 'work',
        profiles: [{ name: 'work' }, { name: 'personal' }],
        activeTab: 'files',
        conflictCount: 2,
      },
      global: {
        stubs: {
          RouterLink: { template: '<a><slot /></a>' },
        },
      },
    })

    const navTabs = wrapper.findAll('nav .k-tab')
    expect(navTabs).toHaveLength(5)
    expect(wrapper.find('.k-tab-count').text()).toBe('2')

    expect(navTabs[0].text()).toBe('Overview')
    await navTabs[2].trigger('click')
    expect(wrapper.emitted('select-tab')[0]).toEqual(['history'])
  })

  it('renders TextDiffViewer rows for additions and deletions', () => {
    const wrapper = mount(TextDiffViewer, {
      props: { leftText: 'hello\nold', rightText: 'hello\nnew' },
    })
    expect(wrapper.findAll('.k-diff-row--del')).toHaveLength(1)
    expect(wrapper.findAll('.k-diff-row--add')).toHaveLength(1)
  })

  it('displays local operation durations in ProfileOverview, ProfileCard, and ServicePanel', () => {
    const overview = mount(ProfileOverview, {
      props: {
        profile: {
          name: 'docs',
          local_dir: '/home/user/docs',
          remote_dir: 'gdrive:kasumi/docs',
          state: 'ready',
          activity: {
            last_complete_sync: { status: 'succeeded', finished_at: 1700000100, duration_ms: 4120 },
            last_attempt: { operation: 'sync', status: 'succeeded', duration_ms: 4120 },
            recent_executions: [
              { execution_id: 'e1', operation: 'sync', started_at: 1700000000, finished_at: 1700000002, duration_ms: 850, status: 'succeeded_no_changes', detail: 'ok', commit_id: 'aaaa1111' },
              { execution_id: 'e2', operation: 'sync', started_at: 1700000090, finished_at: 1700000100, duration_ms: 4120, status: 'succeeded', detail: 'newer', commit_id: 'bbbb2222' },
            ],
          },
        },
        daemonState: { state: 'idle' },
      },
    })
    expect(overview.text()).toContain('4.1s')
    expect(overview.text()).toContain('Duration')
    const rows = overview.findAll('tbody tr')
    expect(rows).toHaveLength(2)
    expect(rows[0].text()).toContain('4.1s')
    expect(rows[1].text()).toContain('850 ms')
    overview.unmount()

    const stream = useDaemonStream()
    stream.logs = [
      { seq: 1, timestamp_unix: 1700000100, profile_name: 'docs', kind: 'sync_completed', detail: 'up=1, down=0, rm=0, mv=0 (2.4 s)' },
    ]
    const panel = mount(ServicePanel)
    expect(panel.text()).toContain('2.4s')
    panel.unmount()
    stream.logs = []
  })

  it('shows compact maintenance status and keeps the job stage inside expanded details', async () => {
    const stream = useDaemonStream()
    stream.jobs = [
      {
        id: 21,
        profile: 'docs',
        operation: 'gc',
        state: 'running',
        dry_run: false,
        progress: { stage: 'analyzing', sub_stage: 'analyzing_reachability', candidate_objects: 10, removed_objects: 3 },
      },
    ]
    const wrapper = mount(ProfileCard, {
      props: {
        profile: { name: 'docs', local_dir: '/d', remote_dir: 'r', key_storage: 'vault' },
        daemonState: { state: 'idle', busy: true },
      },
    })
    expect(wrapper.classes()).toContain('is-syncing')
    expect(wrapper.get('.k-profile-state').text()).toContain('Clean up vault')
    expect(wrapper.find('.k-profile-count').exists()).toBe(false)
    expect(wrapper.find('.k-sync-progress').exists()).toBe(false)
    expect(wrapper.text()).not.toContain('Analyzing retained versions')
    await wrapper.setProps({ expanded: true })
    expect(wrapper.get('.k-profile-activity-detail').text()).toContain('Analyzing retained versions')
    expect(wrapper.find('progress').exists()).toBe(false)
    stream.jobs[0].progress.stage = 'applying'
    stream.jobs[0].progress.sub_stage = 'removing_objects'
    await flushPromises()
    expect(wrapper.get('.k-profile-count').text()).toBe('· 3/10')
    expect(wrapper.get('[aria-expanded]').attributes('aria-expanded')).toBe('true')
    wrapper.unmount()
    stream.jobs = []
  })

  it('supports Windows-style address bar selection, backslash normalization, and file jumping', async () => {
    fetchLocalTree.mockResolvedValueOnce({
      root_hash: 'h',
      total_bytes: 10,
      entries: [
        { path: 'Docs', type: 'directory', size: 0, logical_hash: 'd1' },
        { path: 'Docs/Notes', type: 'directory', size: 0, logical_hash: 'd2' },
        { path: 'Docs/Notes/todo.txt', type: 'file', size: 10, logical_hash: 'f1' },
      ],
    })

    const wrapper = mount(FilesTab, {
      props: { profile: 'demo' },
      global: { stubs: { Teleport: true } },
    })
    await flushPromises()

    await wrapper.find('.k-explorer-path').trigger('click')
    const input = wrapper.find('.k-explorer-path-input')
    expect(input.exists()).toBe(true)
    expect(input.element.value).toBe('/')

    await input.setValue('Docs\\Notes')
    await input.trigger('submit')
    await flushPromises()
    expect(wrapper.find('.k-current-folder').text()).toBe('Notes')
    expect(wrapper.text()).toContain('todo.txt')

    await wrapper.find('.k-explorer-path').trigger('click')
    const secondInput = wrapper.find('.k-explorer-path-input')
    expect(secondInput.element.value).toBe('Docs/Notes')

    // Invalid path keeps edit mode open and marks the field invalid.
    await secondInput.setValue('Docs/Nope')
    await secondInput.trigger('submit')
    expect(wrapper.find('.k-explorer-path--invalid').exists()).toBe(true)

    // Pasting a file path jumps to its parent folder and selects the file.
    await secondInput.setValue('Root/Docs/Notes/todo.txt')
    await secondInput.trigger('submit')
    await flushPromises()
    expect(wrapper.find('.k-current-folder').text()).toBe('Notes')
    expect(wrapper.find('.k-explorer-preview').text()).toContain('todo.txt')

    // Escape cancels editing.
    await wrapper.find('.k-explorer-path').trigger('click')
    expect(wrapper.find('.k-explorer-path-input').exists()).toBe(true)
    await wrapper.find('.k-explorer-path-input').trigger('keydown.escape')
    expect(wrapper.find('.k-explorer-path-input').exists()).toBe(false)
    wrapper.unmount()
  })

  it('prunes removed writers immediately on completion and supports removing all writers in batch', async () => {
    const stream = useDaemonStream()
    fetchRemoteWriters.mockResolvedValue({
      writers: [{ identifier: 'w1' }, { identifier: 'w2' }],
      barriers: [],
    })
    startMaintenanceJob.mockResolvedValue({ id: 55, state: 'running', profile: 'docs', operation: 'remove-writer' })

    const wrapper = mount(QuickActionsCard, {
      props: { profile: 'docs' },
      global: { stubs: { Teleport: true } },
    })
    await wrapper.findAll('button').find((button) => button.text() === 'Inspect remote markers').trigger('click')
    await flushPromises()
    expect(wrapper.findAll('select').at(1).findAll('option').map((o) => o.element.value)).toEqual(['', 'w1', 'w2'])

    await wrapper.findAll('select').at(1).setValue('w1')
    await wrapper.findAll('button').find((button) => button.text() === 'Remove writer').trigger('click')
    await wrapper.findAll('[role="dialog"] button').find((button) => button.text() === 'Confirm').trigger('click')
    await flushPromises()

    fetchRemoteWriters.mockResolvedValueOnce({
      writers: [{ identifier: 'w2' }],
      barriers: [],
    })
    stream.jobs = [
      {
        id: 55,
        profile: 'docs',
        operation: 'remove-writer',
        state: 'completed',
        result: { identifier: 'w1', removed_identifiers: ['w1'], already_absent_identifiers: [] },
      },
    ]
    await nextTick()
    await flushPromises()

    expect(wrapper.findAll('select').at(1).findAll('option').map((o) => o.element.value)).toEqual(['', 'w2'])

    await wrapper.findAll('button').find((button) => button.text().includes('Remove all (1)')).trigger('click')
    await wrapper.findAll('[role="dialog"] button').find((button) => button.text() === 'Confirm').trigger('click')
    expect(startMaintenanceJob).toHaveBeenLastCalledWith('docs', 'remove-writer', { writer_ids: ['w2'] })

    wrapper.unmount()
    stream.jobs = []
  })
})
