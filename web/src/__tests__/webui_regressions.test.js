import { flushPromises, mount } from '@vue/test-utils'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { nextTick } from 'vue'
import { setLocale, t } from '../shared/i18n/index.js'
import en from '../shared/i18n/en.js'
import ptBR from '../shared/i18n/pt-BR.js'
import { translateApiError } from '../shared/lib/errors.js'
import { formatCommitVersionLabel, isMergeCommit, normalizeSearchText } from '../shared/lib/format.js'
import { extractJobMetrics, formatJobHeadline } from '../entities/job/lib/jobFormat.js'
import ErrorBanner from '../shared/ui/ErrorBanner.vue'
import SettingsTab from '../widgets/profile-settings/SettingsTab.vue'
import ProfileCloneRenameModal from '../features/manage-profile/ProfileCloneRenameModal.vue'
import ConflictsTab from '../widgets/profile-conflicts/ConflictsTab.vue'
import FilesTab from '../widgets/file-explorer/FilesTab.vue'
import FileExplorerList from '../widgets/file-explorer/FileExplorerList.vue'
import FilePreviewPane from '../widgets/file-explorer/FilePreviewPane.vue'
import RestoreModal from '../features/restore-files/RestoreModal.vue'
import WorkspaceTopbar from '../pages/profile-workspace/WorkspaceTopbar.vue'
import ProfileOverview from '../widgets/profile-overview/ProfileOverview.vue'
import HistoryTab from '../widgets/profile-history/HistoryTab.vue'
import VaultSpaceCard from '../widgets/profile-maintenance/VaultSpaceCard.vue'
import MaintenanceTab from '../widgets/profile-maintenance/MaintenanceTab.vue'
import SystemDaemonTab from '../widgets/system-dialog/SystemDaemonTab.vue'
import CreateProfileWizardModal from '../features/create-profile/CreateProfileWizardModal.vue'
import ProfileKeyModal from '../features/manage-profile/ProfileKeyModal.vue'
import TextDiffViewer from '../shared/ui/TextDiffViewer.vue'

vi.mock('vue-router', () => ({
  useRouter: () => ({ push: vi.fn(), replace: vi.fn() }),
}))

const mockApi = vi.hoisted(() => ({
  testProfileConnection: vi.fn(),
  createProfile: vi.fn(),
  updateProfile: vi.fn(),
  updateProfileKey: vi.fn(),
  cloneProfile: vi.fn(),
  uploadProfileIcon: vi.fn(),
  deleteProfileIcon: vi.fn(),
  listRcloneRemotes: vi.fn().mockResolvedValue({ remotes: ['gdrive'] }),
  listConflicts: vi.fn(),
  fetchConflictDiff: vi.fn(),
  resolveConflict: vi.fn(),
  fetchLocalTree: vi.fn(),
  fetchRemoteTree: vi.fn(),
  fetchRemoteCommits: vi.fn(),
  fetchRemoteDiff: vi.fn(),
  fetchRemoteHealth: vi.fn(),
  fetchRemoteSummary: vi.fn(),
  restoreRemote: vi.fn(),
  cancelJob: vi.fn(),
  fetchJob: vi.fn(),
  cancelProfileSync: vi.fn(),
  pauseProfile: vi.fn(),
  resumeProfile: vi.fn(),
  triggerSync: vi.fn(),
  setAutostart: vi.fn(),
  setTrayEnabled: vi.fn(),
  fetchWebConfig: vi.fn().mockResolvedValue({ bind: '127.0.0.1', port: 3137, allowed_hosts: [] }),
}))

vi.mock('../entities/profile/profiles.js', async (importOriginal) => {
  const actual = await importOriginal()
  return {
    ...actual,
    listProfiles: vi.fn().mockResolvedValue({
      profiles: [
        { name: 'docs', local_dir: '/home/user/docs', remote_dir: 'gdrive:kasumi/docs', paused: false },
        { name: 'work', local_dir: '/home/user/work', remote_dir: 'gdrive:kasumi/work', paused: false },
      ],
    }),
    testProfileConnection: mockApi.testProfileConnection,
    createProfile: mockApi.createProfile,
    updateProfile: mockApi.updateProfile,
    updateProfileKey: mockApi.updateProfileKey,
    cloneProfile: mockApi.cloneProfile,
    uploadProfileIcon: mockApi.uploadProfileIcon,
    deleteProfileIcon: mockApi.deleteProfileIcon,
    listRcloneRemotes: mockApi.listRcloneRemotes,
  }
})

vi.mock('../features/resolve-conflicts/conflicts.js', async (importOriginal) => ({
  ...await importOriginal(),
  listConflicts: mockApi.listConflicts,
  fetchConflictDiff: mockApi.fetchConflictDiff,
  resolveConflict: mockApi.resolveConflict,
}))

vi.mock('../entities/inspection/remote.js', async (importOriginal) => {
  const actual = await importOriginal()
  return {
    ...actual,
    cachedLocalTree: vi.fn(),
    cachedRemoteTree: vi.fn(),
    cachedRemoteReading: vi.fn(),
    cachedRemoteDiff: vi.fn(),
    fetchLocalTree: mockApi.fetchLocalTree,
    fetchRemoteTree: mockApi.fetchRemoteTree,
    fetchRemoteCommits: mockApi.fetchRemoteCommits,
    fetchRemoteDiff: mockApi.fetchRemoteDiff,
    fetchRemoteHealth: mockApi.fetchRemoteHealth,
    fetchRemoteSummary: mockApi.fetchRemoteSummary,
    fetchRemoteFileLog: vi.fn().mockResolvedValue({ entries: [] }),
    readFileChunk: vi.fn().mockResolvedValue({ bytes: new TextEncoder().encode('ok'), done: true }),
    restoreRemote: mockApi.restoreRemote,
  }
})

vi.mock('../features/sync-preview/api.js', () => ({ startPreviewJob: vi.fn() }))

vi.mock('../entities/job/maintenance.js', () => ({
  startMaintenanceJob: vi.fn(),
  fetchJob: mockApi.fetchJob,
  cancelJob: mockApi.cancelJob,
  listJobs: vi.fn().mockResolvedValue({ jobs: [] }),
}))

vi.mock('../entities/daemon/daemon.js', async (importOriginal) => {
  const actual = await importOriginal()
  return {
    ...actual,
    cancelProfileSync: mockApi.cancelProfileSync,
    pauseProfile: mockApi.pauseProfile,
    resumeProfile: mockApi.resumeProfile,
    triggerSync: mockApi.triggerSync,
    setAutostart: mockApi.setAutostart,
    setTrayEnabled: mockApi.setTrayEnabled,
    fetchWebConfig: mockApi.fetchWebConfig,
  }
})

import { useDaemonStream } from '../entities/daemon/useDaemonStream.js'
import { refreshProfiles, useProfiles } from '../entities/profile/useProfiles.js'

afterEach(() => {
  vi.clearAllMocks()
  setLocale('en')
  useDaemonStream().daemonStatus = null
})

describe('Web UI & Daemon API regressions', () => {
  it('W-01: tests form overrides, invalidates stale test badge on edit, and verifies before saving', async () => {
    mockApi.testProfileConnection.mockResolvedValueOnce({ ready: true })
    mockApi.testProfileConnection.mockResolvedValueOnce({ ready: false, code: 'backend_unavailable', detail: 'bad remote' })
    const profile = { name: 'docs', local_dir: '/data/docs', remote_dir: 'gdrive:docs', key_storage: 'file', sync_interval_seconds: 300 }
    const wrapper = mount(SettingsTab, { props: { profile }, global: { stubs: { Teleport: true } } })
    try {
      await flushPromises()
      await wrapper.get('#settings-remote').setValue('missing:vault')
      await wrapper.get('header button').trigger('click')
      await flushPromises()
      expect(mockApi.testProfileConnection).toHaveBeenCalledWith(
        'docs',
        expect.objectContaining({ remote_dir: 'missing:vault', local_dir: '/data/docs' }),
        expect.any(Object)
      )
      expect(wrapper.find('.k-alert--ok').exists()).toBe(true)

      await wrapper.get('#settings-remote').setValue('broken:vault')
      expect(wrapper.find('.k-alert--ok').exists()).toBe(false)
      expect(wrapper.find('.k-alert--warn').exists()).toBe(true)

      mockApi.updateProfile.mockRejectedValueOnce({ status: 422, code: 'backend_unavailable', message: 'remote failed' })
      await wrapper.get('form').trigger('submit')
      await flushPromises()
      expect(mockApi.updateProfile).toHaveBeenCalledWith('docs', expect.objectContaining({ verify: true, remote_dir: 'broken:vault' }))
      expect(wrapper.get('#settings-remote').classes()).toContain('k-input--invalid')
    } finally {
      wrapper.unmount()
    }
  })

  it('W-02: resolves directory-vs-file conflicts clearly and shows artifact preview even with null canonical', async () => {
    mockApi.listConflicts.mockResolvedValueOnce({
      groups: [{ canonical_path: 'folder', canonical_is_directory: true, canonical_exists: true, artifacts: [{ path: 'folder.kasumiconflict_local', size: 12 }] }],
    })
    mockApi.fetchConflictDiff.mockResolvedValueOnce({
      canonical: null,
      canonical_is_directory: true,
      artifact: { path: 'folder.kasumiconflict_local', size: 12, hex: '616263' },
    })
    const wrapper = mount(ConflictsTab, { props: { profile: 'docs' } })
    try {
      await flushPromises()
      expect(wrapper.text()).toContain('folder')
      expect(wrapper.text()).toContain('File vs. folder conflict')
      expect(wrapper.text()).toContain('Use conflict file (move folder to recovery)')
      expect(wrapper.text()).toContain('The current canonical path is a folder')
      expect(wrapper.text()).toContain('abc')
    } finally {
      wrapper.unmount()
    }
  })

  it('W-03: uses ?download=1 with filename attribute', async () => {
    setLocale('pt-BR')
    mockApi.fetchLocalTree.mockResolvedValueOnce({
      commit_id: 'c1',
      height: 1,
      created_at: 1760000000,
      entries: [
        { path: 'docs/café.txt', type: 'file', size: 24 },
      ],
    })
    const wrapper = mount(FilesTab, { props: { profile: 'docs' }, global: { stubs: { RestoreModal: true, Teleport: true } } })
    try {
      await flushPromises()
      await wrapper.get('[data-entry-path="docs"]').trigger('click')
      await flushPromises()
      await wrapper.get('[data-entry-path="docs/café.txt"]').trigger('click')
      await flushPromises()
      const link = wrapper.get('a.k-btn--primary')
      expect(link.attributes('href')).toContain('download=1')
      expect(link.attributes('download')).toBe('café.txt')
    } finally {
      wrapper.unmount()
    }
  })

  it('W-04 & W-20 & W-15: single-click opens folder in all 3 modes, semantic table in details, and Escape restores focus', async () => {
    const items = [
      { path: 'work', name: 'work', kind: 'directory' },
      { path: 'alpha.txt', name: 'alpha.txt', kind: 'file', size: 10 },
    ]
    for (const view of ['icons', 'list', 'details']) {
      const list = mount(FileExplorerList, { props: { items, view, profile: 'docs', local: true } })
      await list.get('[data-entry-path="work"]').trigger('click')
      expect(list.emitted('open-folder')).toEqual([['work']])
      if (view === 'details') {
        expect(list.find('table.k-explorer-table').exists()).toBe(true)
        expect(list.findAll('thead th[scope="col"] button.k-table-sort').length).toBe(3)
        expect(list.find('.k-explorer-columns').exists()).toBe(false)
      }
      list.unmount()
    }

    mockApi.fetchLocalTree.mockResolvedValueOnce({ entries: [{ path: 'alpha.txt', type: 'file', size: 10 }] })
    const container = document.createElement('div')
    document.body.appendChild(container)
    const tab = mount(FilesTab, { props: { profile: 'docs' }, attachTo: container, global: { stubs: { FilePreviewPane: true, RestoreModal: true } } })
    try {
      await flushPromises()
      await tab.get('[data-entry-path="alpha.txt"]').trigger('click')
      await flushPromises()
      expect(tab.find('.k-explorer-preview').exists()).toBe(true)
      await tab.get('.k-file-browser').trigger('keydown', { key: 'Escape' })
      await flushPromises()
      expect(tab.find('.k-explorer-preview').exists()).toBe(false)
      expect(document.activeElement?.getAttribute('data-entry-path')).toBe('alpha.txt')
    } finally {
      tab.unmount()
      container.remove()
    }
  })

  it('W-05 & W-28: displays structured health reasons/actions and retains persisted GC executions', async () => {
    setLocale('pt-BR')
    mockApi.fetchRemoteHealth.mockResolvedValueOnce({
      healthy: false,
      state: 'critical',
      missing_content_count: 2,
      active_writer_count: 0,
      orphan_content_count: 1,
      structured_reasons: [{ code: 'missing_contents', count: 2, detail: 'missing content objects' }],
    })
    const card = mount(VaultSpaceCard, { props: { profile: 'docs' } })
    try {
      await card.findAll('button')[1].trigger('click')
      await flushPromises()
      expect(card.text()).toContain('2 bloco(s) de conteúdo criptografado ausente(s)')
      expect(card.text()).not.toContain('kasumi ')
    } finally {
      card.unmount()
    }

    const maint = mount(MaintenanceTab, {
      props: {
        profile: 'docs',
        profileData: {
          activity: {
            recent_executions: [
              { execution_id: 'e1', operation: 'garbage_collect', status: 'succeeded', started_at: 1700000100, finished_at: 1700000105, duration_ms: 5000, summary_a: 3, summary_bytes: 1024 },
            ],
          },
        },
      },
    })
    try {
      expect(maint.text()).toContain('Limpeza do cofre')
      expect(maint.text()).toContain('Registrado no banco local')
    } finally {
      maint.unmount()
    }
  })

  it('W-06: translates all 8 raw backend error classes into pt-BR and en without leaking CLI flags or raw codes', () => {
    const samples = [
      { code: 'sync_interval_invalid', message: 'sync_interval_seconds must be <= 86400' },
      { code: 'backend_unavailable', message: 'backend_unavailable: rclone failed' },
      { code: 'forbidden', message: 'forbidden' },
      { code: 'profile_already_exists', message: 'profile already exists' },
      { code: 'destination_overlap', message: 'restore destination overlaps local_dir' },
      { code: 'cancelled', message: 'FastCDC upload cancelled' },
      { code: 'unsupported_icon_format', message: 'unsupported icon image format' },
      { code: 'duplicate_profile_paths', message: 'profile local_dir overlaps active' },
    ]
    for (const lang of ['pt-BR', 'en']) {
      setLocale(lang)
      for (const sample of samples) {
        const res = translateApiError(sample, t)
        expect(res.message).toBeTruthy()
        expect(res.message).not.toContain('sync_interval_seconds')
        expect(res.message).not.toContain('backend_unavailable')
        expect(res.message).not.toContain('--allow-empty-local')
        expect(res.message).not.toContain('FastCDC')
        const banner = mount(ErrorBanner, { props: { error: sample } })
        expect(banner.get('[role="alert"]').text()).toContain(res.message)
        banner.unmount()
      }
    }
  })

  it('W-07 & W-14: topbar captures wasRunning on cancel, Overview uses neutral cancelled banner, and paused sync explains tooltip', async () => {
    const stream = useDaemonStream()
    stream.daemonStatus = { profiles: [{ name: 'docs', state: 'running_sync', last_outcome: 'cancelled' }] }
    mockApi.cancelProfileSync.mockImplementationOnce(async () => {
      stream.daemonStatus = { profiles: [{ name: 'docs', state: 'idle', last_outcome: 'cancelled' }] }
      return { failures: [] }
    })
    const topbar = mount(WorkspaceTopbar, {
      props: {
        profileName: 'docs',
        profiles: [{ name: 'docs', paused: false }],
        daemonState: { state: 'running_sync', paused: false },
      },
      global: { stubs: { RouterLink: true } },
    })
    await topbar.get('.k-workspace-actions button.k-btn--danger').trigger('click')
    await flushPromises()
    expect(mockApi.cancelProfileSync).toHaveBeenCalledWith('docs')
    await topbar.setProps({ daemonState: { state: 'idle', paused: true }, profiles: [{ name: 'docs', paused: true }] })
    expect(topbar.get('.k-workspace-actions .k-btn-wrap').attributes('title')).toContain('Resume the profile to sync')
    topbar.unmount()

    const overview = mount(ProfileOverview, {
      props: { profile: { name: 'docs' }, daemonState: { last_outcome: 'cancelled', last_error: '' } },
    })
    expect(overview.find('.k-alert--error').exists()).toBe(false)
    expect(overview.find('.k-alert--info').text()).toContain('cancelled')
    overview.unmount()
  })

  it('W-08: RestoreModal validates destination overlap immediately and supports async job progress + cancellation', async () => {
    vi.useFakeTimers()
    mockApi.restoreRemote.mockResolvedValueOnce({ id: 99, state: 'running', operation: 'restore', progress: { files_done: 1, files_total: 4, bytes: 100, total_bytes: 400 } })
    mockApi.cancelJob.mockResolvedValueOnce({ id: 99, cancelling: true })
    mockApi.fetchJob.mockResolvedValue({ id: 99, state: 'cancelled', operation: 'restore', result: { code: 'cancelled', cancelled: true } })

    const modal = mount(RestoreModal, {
      props: { open: true, profile: 'docs', localDir: '/home/user/docs' },
      global: { stubs: { Teleport: true } },
    })
    try {
      await modal.get('#restore-dst-input').setValue('/home/user/docs/sub')
      await modal.findAll('footer button').at(-1).trigger('click')
      await flushPromises()
      expect(mockApi.restoreRemote).not.toHaveBeenCalled()
      expect(modal.get('[role="alert"]').text()).toContain('cannot match')

      await modal.get('#restore-dst-input').setValue('/tmp/restore-target')
      await modal.findAll('footer button').at(-1).trigger('click')
      await flushPromises()
      expect(mockApi.restoreRemote).toHaveBeenCalledWith('docs', expect.objectContaining({ dst: '/tmp/restore-target', async: true, dryRun: false }))
      expect(modal.text()).toContain('1 of 4 file(s)')

      await modal.get('footer button.k-btn--danger').trigger('click')
      expect(mockApi.cancelJob).toHaveBeenCalledWith(99)
      await vi.advanceTimersByTimeAsync(550)
      await flushPromises()
      expect(modal.find('.k-alert--error').exists()).toBe(false)
      expect(modal.find('.k-alert--info').text()).toContain('cancelled')
    } finally {
      vi.useRealTimers()
      modal.unmount()
    }
  })

  it('W-11 & W-16: Settings stages invalid icons near picker until save; Clone modal sends custom non-overlapping paths', async () => {
    const profile = { name: 'docs', local_dir: '/home/user/docs', remote_dir: 'gdrive:kasumi/docs', sync_interval_seconds: 300 }
    const settings = mount(SettingsTab, { props: { profile }, global: { stubs: { Teleport: true } } })
    await flushPromises()
    const badFile = new File(['bad'], 'evil.exe', { type: 'application/x-msdownload' })
    Object.defineProperty(settings.get('input[type="file"]').element, 'files', { value: [badFile], configurable: true })
    await settings.get('input[type="file"]').trigger('change')
    expect(mockApi.uploadProfileIcon).not.toHaveBeenCalled()
    expect(settings.find('.k-error-banner').exists()).toBe(true)
    settings.unmount()

    await refreshProfiles()
    mockApi.cloneProfile.mockResolvedValueOnce({ name: 'docs-copy' })
    const cloneModal = mount(ProfileCloneRenameModal, { props: { open: true, mode: 'clone', profile }, global: { stubs: { Teleport: true } } })
    try {
      await cloneModal.get('#clone-local-dir').setValue('/home/user/docs')
      expect(cloneModal.get('[role="alert"]').text()).toContain('overlaps')
      await cloneModal.get('#clone-local-dir').setValue('/home/user/docs-copy')
      await cloneModal.get('form').trigger('submit')
      await flushPromises()
      expect(mockApi.cloneProfile).toHaveBeenCalledWith('docs', 'docs-copy', { local_dir: '/home/user/docs-copy', remote_dir: 'gdrive:kasumi/docs' })
    } finally {
      cloneModal.unmount()
    }
  })

  it('W-12 & W-13 & W-17 & W-27: hydrates missing vault date, searches accent-insensitively, shows merge parents and height 0', async () => {
    mockApi.fetchRemoteTree.mockResolvedValueOnce({ commit_id: 'abc1234', height: 0, entries: [{ path: 'Relatório/café.txt', type: 'file', size: 5 }] })
    mockApi.fetchRemoteCommits.mockResolvedValue({
      commits: [
        { commit_id: 'merge1', height: 2, created_at: 1760000100, parent_ids: ['p1', 'p2'] },
        { commit_id: 'sib1', height: 2, created_at: 1760000090, parent_ids: ['p1'] },
        { commit_id: 'abc1234', height: 0, created_at: 1760000050, parent_ids: [] },
      ],
    })
    mockApi.fetchLocalTree.mockResolvedValueOnce({ commit_id: 'abc1234', height: 0, created_at: 1760000050, entries: [{ path: 'Relatório/café.txt', type: 'file', size: 5 }] })
    const files = mount(FilesTab, { props: { profile: 'docs', paused: true }, global: { stubs: { FilePreviewPane: true, RestoreModal: true } } })
    await flushPromises()
    expect(files.text()).toContain('Latest snapshot')
    expect(files.text()).toContain('paused')
    expect(normalizeSearchText('Relatório')).toBe('relatorio')
    await files.get('input[type="search"]').setValue('relatorio')
    expect(files.text()).toContain('Relatório')
    await files.findAll('.k-segmented button').find((b) => b.text() === 'Vault').trigger('click')
    await flushPromises()
    expect(files.get('.k-snapshot-context').text()).toContain('v0')
    expect(files.get('.k-snapshot-context').text()).not.toContain('—')
    files.unmount()

    const counts = new Map([[2, 2]])
    expect(formatCommitVersionLabel({ id: 'merge123456', height: 2 }, counts)).toBe('#2 · merge12')
    expect(isMergeCommit({ parents: ['a', 'b'] })).toBe(true)

    const hist = mount(HistoryTab, { props: { profile: 'docs' } })
    await flushPromises()
    expect(hist.text()).toContain('Merge')
    expect(hist.text()).toContain('Compare with parent')
    hist.unmount()
  })

  it('W-18: SystemDaemonTab separates autostart Enabled badge from Disable action button', async () => {
    setLocale('pt-BR')
    const stream = useDaemonStream()
    stream.daemonStatus = { autostart: { supported: true, installed: true, method: 'registry' } }
    const tab = mount(SystemDaemonTab)
    await flushPromises()
    expect(tab.text()).toContain('Ativado')
    expect(tab.text()).toContain('Desativar')
    tab.unmount()
  })

  it('requires confirmed vault password and salt in CreateProfileWizardModal & ProfileKeyModal', async () => {
    setLocale('pt-BR')
    mockApi.createProfile.mockResolvedValue({ name: 'vault1' })
    const wizard = mount(CreateProfileWizardModal, {
      props: { open: true },
      global: { stubs: { Teleport: true } },
    })
    try {
      await wizard.get('[data-testid="wizard-name"]').setValue('vault1')
      await wizard.get('[data-testid="wizard-local"]').setValue('D:\\Vault')
      await wizard.get('[data-testid="wizard-remote"]').setValue('gdrive:kasumi/vault1')
      await wizard.get('[data-testid="wizard-next"]').trigger('click')
      await flushPromises()

      // Short password blocked cleanly
      await wizard.get('#wizard-vault-password').setValue('short')
      await wizard.get('#wizard-vault-password-confirm').setValue('short')
      await wizard.get('#wizard-salt-password').setValue('0123456789abcdef')
      await wizard.get('#wizard-salt-password-confirm').setValue('0123456789abcdef')
      await wizard.get('#wizard-create-form').trigger('submit')
      expect(mockApi.createProfile).not.toHaveBeenCalled()
      expect(wizard.get('.k-error-banner-main').text()).toContain('12')

      // Mismatched password blocked cleanly
      await wizard.get('#wizard-vault-password').setValue('long-enough-pw')
      await wizard.get('#wizard-vault-password-confirm').setValue('different-pw!!')
      await wizard.get('#wizard-create-form').trigger('submit')
      expect(mockApi.createProfile).not.toHaveBeenCalled()
      expect(wizard.get('#wizard-vault-password-confirm').attributes('aria-invalid')).toBe('true')
      expect(wizard.get('.k-error-banner-main').text()).toContain('não coincidem')

      // Mismatched salt blocked cleanly
      await wizard.get('#wizard-vault-password-confirm').setValue('long-enough-pw')
      await wizard.get('#wizard-salt-password-confirm').setValue('wrong-salt-confirm')
      await wizard.get('#wizard-create-form').trigger('submit')
      expect(mockApi.createProfile).not.toHaveBeenCalled()
      expect(wizard.get('#wizard-salt-password-confirm').attributes('aria-invalid')).toBe('true')

      // Matching >= 12 password & >= 16 salt submits cleanly
      await wizard.get('#wizard-salt-password-confirm').setValue('0123456789abcdef')
      await wizard.get('#wizard-create-form').trigger('submit')
      await flushPromises()
      expect(mockApi.createProfile).toHaveBeenCalledWith(expect.objectContaining({
        name: 'vault1',
        password: 'long-enough-pw',
        salt_password: '0123456789abcdef',
      }))
    } finally {
      wizard.unmount()
    }

    mockApi.updateProfileKey.mockResolvedValue({ ok: true })
    const keyModal = mount(ProfileKeyModal, {
      props: { open: true, profile: { name: 'vault1' } },
      global: { stubs: { Teleport: true } },
    })
    try {
      await keyModal.get('#profile-key-password').setValue('long-enough-pw')
      await keyModal.get('#profile-key-password-confirm').setValue('long-enough-pw')
      await keyModal.get('#profile-key-salt').setValue('0123456789abcdef')
      await keyModal.get('#profile-key-salt-confirm').setValue('mismatch-salt-123')
      await keyModal.get('#settings-key-form').trigger('submit')
      expect(mockApi.updateProfileKey).not.toHaveBeenCalled()
      expect(keyModal.get('#profile-key-salt-confirm').attributes('aria-invalid')).toBe('true')

      await keyModal.get('#profile-key-salt-confirm').setValue('0123456789abcdef')
      await keyModal.get('#settings-key-form').trigger('submit')
      await flushPromises()
      expect(mockApi.updateProfileKey).toHaveBeenCalledWith('vault1', {
        password: 'long-enough-pw',
        salt_password: '0123456789abcdef',
        replace: false,
      })
    } finally {
      keyModal.unmount()
    }
  })

  it('maintains 100% key and placeholder parity between en and pt-BR locales', () => {
    const flatten = (obj, prefix = '') => {
      const out = new Map()
      for (const [k, v] of Object.entries(obj)) {
        const key = prefix ? `${prefix}.${k}` : k
        if (v && typeof v === 'object' && !Array.isArray(v)) {
          for (const [ck, cv] of flatten(v, key)) out.set(ck, cv)
        } else {
          out.set(key, v)
        }
      }
      return out
    }
    const placeholders = (str) => [...String(str).matchAll(/\{(\w+)\}/g)].map((m) => m[1]).sort()

    const enMap = flatten(en)
    const ptMap = flatten(ptBR)
    expect([...ptMap.keys()].sort()).toEqual([...enMap.keys()].sort())
    for (const [key, enVal] of enMap.entries()) {
      expect(placeholders(ptMap.get(key)), `placeholder mismatch for ${key}`).toEqual(placeholders(enVal))
    }
    expect(enMap.has('wizard.advSyncInterval')).toBe(true)
    expect(enMap.has('maintenance.healthReason.invalid_contents')).toBe(true)
    expect(enMap.has('maintenance.restoredFiles')).toBe(true)
  })

  it('reads restore summary counts, defers Settings icon mutation until save succeeds, and aligns wizard/health/format/i18n', async () => {
    // Bug #2: RestoreModal dry-run preview & async summary + jobFormat restore op
    mockApi.restoreRemote.mockResolvedValueOnce({
      files_restored: 3,
      directories_created: 1,
      bytes_restored: 2048,
    })
    const restoreModal = mount(RestoreModal, {
      props: { open: true, profile: 'docs', localDir: '/home/user/docs' },
      global: { stubs: { Teleport: true } },
    })
    try {
      await restoreModal.get('#restore-dst-input').setValue('/tmp/restore-summary')
      await restoreModal.findAll('footer button').at(-2).trigger('click')
      await flushPromises()
      expect(restoreModal.text()).toContain('3')
    } finally {
      restoreModal.unmount()
    }

    const restoreMetrics = extractJobMetrics({
      operation: 'restore',
      status: 'succeeded',
      summary: { files_restored: 4, bytes_restored: 4096 },
    }, t)
    expect(restoreMetrics).toEqual([
      ['maintenance.restoredFiles', 4],
      ['maintenance.restoredBytes', '4.0 KiB'],
    ])
    expect(formatJobHeadline({
      operation: 'restore',
      status: 'succeeded',
      summary: { files_restored: 4, bytes_restored: 4096 },
    }, t)).toContain('4')

    // Bug #4: SettingsTab updates profile settings BEFORE uploading custom icon
    mockApi.updateProfile.mockRejectedValueOnce({ status: 400, code: 'invalid_config', message: 'bad dir' })
    const profile = { name: 'docs', local_dir: '/home/user/docs', remote_dir: 'gdrive:kasumi/docs', sync_interval_seconds: 300 }
    const settings = mount(SettingsTab, { props: { profile }, global: { stubs: { Teleport: true } } })
    try {
      await flushPromises()
      const goodFile = new File([new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])], 'icon.png', { type: 'image/png' })
      Object.defineProperty(settings.get('input[type="file"]').element, 'files', { value: [goodFile], configurable: true })
      await settings.get('input[type="file"]').trigger('change')
      await flushPromises()
      await settings.get('form').trigger('submit')
      await flushPromises()
      expect(mockApi.updateProfile).toHaveBeenCalledTimes(1)
      expect(mockApi.uploadProfileIcon).not.toHaveBeenCalled()
    } finally {
      settings.unmount()
    }

    // Bug #6: CreateProfileWizardModal defaults to min_history_depth=5 and min_history_age_hours=6 and translates advanced labels
    setLocale('pt-BR')
    mockApi.createProfile.mockResolvedValueOnce({ name: 'newprof' })
    const wizard = mount(CreateProfileWizardModal, {
      props: { open: true },
      global: { stubs: { Teleport: true } },
    })
    try {
      await flushPromises()
      expect(wizard.text()).not.toContain('Sync interval (seconds')
      await wizard.get('[data-testid="wizard-name"]').setValue('newprof')
      await wizard.get('[data-testid="wizard-local"]').setValue('/tmp/newprof')
      await wizard.get('[data-testid="wizard-remote"]').setValue('gdrive:kasumi/newprof')
      await wizard.get('[data-testid="wizard-next"]').trigger('click')
      await flushPromises()
      await wizard.get('#wizard-vault-password').setValue('long-enough-pw')
      await wizard.get('#wizard-vault-password-confirm').setValue('long-enough-pw')
      await wizard.get('#wizard-salt-password').setValue('0123456789abcdef')
      await wizard.get('#wizard-salt-password-confirm').setValue('0123456789abcdef')
      await wizard.get('#wizard-create-form').trigger('submit')
      await flushPromises()
      expect(mockApi.createProfile).toHaveBeenCalledWith(expect.objectContaining({
        min_history_depth: 5,
        min_history_age_hours: 6,
      }))
    } finally {
      wizard.unmount()
    }

    // Bug #9, #10, #11, #14: VaultSpaceCard, format.js, ProfileOverview problem banner, and TextDiffViewer i18n
    setLocale('pt-BR')
    mockApi.fetchRemoteHealth.mockResolvedValueOnce({
      healthy: false,
      state: 'degraded',
      writer_count: 2,
      orphan_count: 7,
      structured_reasons: [{ code: 'invalid_contents', count: 4, detail: 'bad manifest' }],
    })
    const spaceCard = mount(VaultSpaceCard, {
      props: { profile: 'docs' },
    })
    try {
      await spaceCard.findAll('button')[1].trigger('click')
      await flushPromises()
      expect(spaceCard.text()).toContain('2')
      expect(spaceCard.text()).toContain('7')
      expect(spaceCard.text()).toContain(t('maintenance.healthReason.invalid_contents', { count: 4 }))
    } finally {
      spaceCard.unmount()
    }

    expect(isMergeCommit({ parent_ids: ['a', 'b'] })).toBe(true)
    expect(formatCommitVersionLabel({ commit_id: '0123456789abcdef', height: 2 }, new Map([[2, 2]]))).toBe('#2 · 0123456')

    const overview = mount(ProfileOverview, {
      props: { profile: { name: 'docs', state: 'problem', problem: 'missing remote', local_dir: '/tmp/d', remote_dir: 'gdrive:d' } },
    })
    try {
      expect(overview.find('.k-error-banner').text()).toContain('missing remote')
    } finally {
      overview.unmount()
    }

    const diffViewer = mount(TextDiffViewer, {
      props: { leftText: 'a', rightText: 'b' },
    })
    try {
      expect(diffViewer.text()).toContain(t('history.before'))
      expect(diffViewer.text()).toContain(t('history.after'))
      expect(diffViewer.text()).not.toContain('Before → After')
    } finally {
      diffViewer.unmount()
    }
  })

  it('QA-03 & QA-04 & QA-26 & QA-27 & QA-28: readable errors, absent-canonical conflicts, and search normalization', async () => {
    setLocale('pt-BR')
    // QA-03: RestoreModal overlap error must render plain message text, not serialized JSON.
    const restoreModal = mount(RestoreModal, {
      props: { open: true, profile: 'docs', localDir: 'D:\\Data\\Docs' },
      global: { stubs: { Teleport: true } },
    })
    try {
      await restoreModal.get('#restore-dst-input').setValue('d:/data/docs')
      await restoreModal.findAll('footer button').at(-1).trigger('click')
      await flushPromises()
      const alertText = restoreModal.get('[role="alert"]').text()
      expect(alertText).toContain('pasta local do perfil')
      expect(alertText).not.toContain('"isCancelled"')
      expect(alertText).not.toContain('"message"')
    } finally {
      restoreModal.unmount()
    }

    // QA-04: Absent canonical conflict explains disabled keepCurrent, promotes keepArtifact, and enables preview.
    mockApi.listConflicts.mockResolvedValueOnce({
      groups: [{ canonical_path: 'deleted.txt', canonical_exists: false, canonical_is_directory: false, artifacts: [{ path: 'deleted.txt.kasumiconflict_remote', size: 5 }] }],
    })
    mockApi.fetchConflictDiff.mockResolvedValueOnce({
      canonical: null,
      artifact: { path: 'deleted.txt.kasumiconflict_remote', size: 5, hex: '68656c6c6f' },
    })
    mockApi.resolveConflict.mockResolvedValueOnce({ removed_artifacts: ['deleted.txt.kasumiconflict_remote'] })
    const conflicts = mount(ConflictsTab, { props: { profile: 'docs' } })
    try {
      await flushPromises()
      expect(conflicts.text()).toContain('O arquivo atual foi removido neste dispositivo')
      const buttons = conflicts.findAll('.k-main-pane section button')
      expect(buttons[0].element.disabled).toBe(true)
      expect(buttons[1].classes()).toContain('k-btn--primary')
      const previewBtn = buttons.find((b) => b.text().includes('Simular resolução'))
      expect(previewBtn).toBeTruthy()
      await previewBtn.trigger('click')
      await flushPromises()
      expect(mockApi.resolveConflict).toHaveBeenCalledWith('docs', expect.objectContaining({ choice: 'keep_artifact', dryRun: true }))
    } finally {
      conflicts.unmount()
    }

    // QA-26: ignore path escape with config_failure maps to invalid_path instead of generic configFailure.
    const ignoreErr = translateApiError({ code: 'config_failure', error: 'path escapes synchronized root' }, t, 'ignore.checkFailed')
    expect(ignoreErr.code).toBe('invalid_path')
    expect(ignoreErr.message).toContain('inválido')

    // QA-27 & QA-28: Windows slash normalization in search and accurate empty filter hint.
    expect(normalizeSearchText('D:\\Pasta\\Arquivo')).toBe('d:/pasta/arquivo')
    expect(t('hub.filterEmptyHint')).not.toContain('filtro')
  })

  it('QA-01 & QA-08 & QA-51 & QA-50: SettingsTab interval bounds, dirty discard, local_dir confirm, and 2 MiB preview cap', async () => {
    setLocale('pt-BR')
    const profile = { name: 'docs', local_dir: '/data/docs', remote_dir: 'gdrive:docs', key_storage: 'file', sync_interval_seconds: 300 }
    const settings = mount(SettingsTab, { props: { profile }, global: { stubs: { Teleport: true } } })
    try {
      await flushPromises()
      // QA-08: interval = 5 is blocked client-side with clear 10..86400 range message.
      const intervalInput = settings.get('input[type="number"][max="86400"]')
      await intervalInput.setValue('5')
      // QA-51: dirty badge and discard button appear and restore initial value cleanly.
      expect(settings.text()).toContain('Alterações não salvas')
      await settings.get('form').trigger('submit')
      await flushPromises()
      expect(mockApi.updateProfile).not.toHaveBeenCalled()
      expect(settings.text()).toContain('10 e 86400')

      const discardBtn = settings.findAll('form button[type="button"]').find((b) => b.text().includes('Descartar'))
      expect(discardBtn).toBeTruthy()
      await discardBtn.trigger('click')
      await flushPromises()
      expect(Number(intervalInput.element.value)).toBe(300)
      expect(settings.text()).not.toContain('Alterações não salvas')

      // QA-01: changing local_dir prompts confirmation modal before PATCH /v1/profiles/:name.
      await settings.get('#settings-local').setValue('/other/folder')
      await settings.get('form').trigger('submit')
      await flushPromises()
      expect(mockApi.updateProfile).not.toHaveBeenCalled()
      expect(settings.text()).toContain('Confirmar troca de pasta local')

      mockApi.updateProfile.mockResolvedValueOnce({})
      await settings.get('[role="dialog"] button.k-btn--danger').trigger('click')
      await flushPromises()
      expect(mockApi.updateProfile).toHaveBeenCalledWith('docs', expect.objectContaining({ local_dir: '/other/folder' }))
    } finally {
      settings.unmount()
    }

    // QA-50: FilePreviewPane stops appending after 2 MiB and displays limit notice.
    const remoteMod = await import('../entities/inspection/remote.js')
    const chunk256 = new Uint8Array(256 * 1024).fill(65)
    vi.mocked(remoteMod.readFileChunk).mockResolvedValue({ bytes: chunk256, done: false })
    const preview = mount(FilePreviewPane, {
      props: { profile: 'docs', path: 'huge.log', local: true, entry: { path: 'huge.log', type: 'file', size: 5 * 1024 * 1024 } },
    })
    try {
      await flushPromises()
      for (let i = 0; i < 7; i++) {
        const moreBtn = preview.findAll('button').find((b) => b.text().includes('Ler mais'))
        if (!moreBtn) break
        await moreBtn.trigger('click')
        await flushPromises()
      }
      expect(preview.text()).toContain('2 MiB')
      expect(preview.findAll('button').some((b) => b.text().includes('Ler mais'))).toBe(false)
    } finally {
      vi.mocked(remoteMod.readFileChunk).mockResolvedValue({ bytes: new TextEncoder().encode('ok'), done: true })
      preview.unmount()
    }
  })
})
