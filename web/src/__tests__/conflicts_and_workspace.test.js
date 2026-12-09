import { flushPromises, mount } from '@vue/test-utils'
import { reactive } from 'vue'
import { afterEach, describe, expect, it, vi } from 'vitest'
import ProfileWorkspaceView from '../pages/profile-workspace/ProfileWorkspaceView.vue'
import ConflictsTab from '../widgets/profile-conflicts/ConflictsTab.vue'
import { applyConflictRecovery, fetchConflictDiff, listConflictRecovery, listConflicts, resolveConflict } from '../features/resolve-conflicts/conflicts.js'
import { clearProfiles } from '../entities/profile/useProfiles.js'
import { useToasts } from '../shared/ui/useToasts.js'
import { listProfiles } from '../entities/profile/profiles.js'

const route = reactive({ params: { name: 'alpha', tab: 'overview' }, query: {} })

vi.mock('vue-router', () => ({
  useRoute: () => route,
  useRouter: () => ({ push: vi.fn(), replace: vi.fn() }),
  RouterLink: { template: '<a><slot /></a>' },
}))

vi.mock('../entities/profile/profiles.js', () => ({
  listProfiles: vi.fn().mockResolvedValue({
    profiles: [
      { name: 'alpha', local_dir: '/alpha', remote_dir: 'r:alpha', key_storage: 'file', state: 'ready' },
      { name: 'beta', local_dir: '/beta', remote_dir: 'r:beta', key_storage: 'file', state: 'ready' },
    ],
  }),
  getProfile: vi.fn(),
}))

vi.mock('../entities/daemon/daemon.js', () => ({
  fetchDaemonLogs: vi.fn().mockResolvedValue({ latest_seq: 0, events: [] }),
  fetchDaemonStatus: vi.fn().mockResolvedValue({ running: true, profiles: [] }),
}))

vi.mock('../shared/api/sse.js', () => ({
  connectEventStream: () => ({ close() {} }),
}))

vi.mock('../features/resolve-conflicts/conflicts.js', async (importOriginal) => ({
  ...await importOriginal(),
  listConflicts: vi.fn(),
  fetchConflictDiff: vi.fn(),
  resolveConflict: vi.fn(),
  listConflictRecovery: vi.fn(),
  applyConflictRecovery: vi.fn(),
}))

describe('Workspace lazy conflicts and error/stale-response isolation', () => {
  afterEach(() => {
    clearProfiles()
    vi.clearAllMocks()
    route.params = { name: 'alpha', tab: 'overview' }
  })

  it('never scans conflicts when opening overview or files, even across profile switches', async () => {
    const wrapper = mount(ProfileWorkspaceView, {
      global: {
        stubs: {
          FilesTab: true,
          HistoryTab: true,
          MaintenanceTab: true,
          SettingsTab: true,
          SystemModal: true,
          PreviewChangesModal: true,
          UnlockModal: true,
          RouterLink: { template: '<a><slot /></a>' },
        },
      },
    })
    await flushPromises()
    expect(listProfiles).toHaveBeenCalledTimes(1)
    expect(listConflicts).not.toHaveBeenCalled()

    route.params.tab = 'files'
    await flushPromises()
    route.params.name = 'beta'
    await flushPromises()
    expect(listConflicts).not.toHaveBeenCalled()
    wrapper.unmount()
  })

  it('distinguishes loading, error, and empty states and discards stale profile/artifact results', async () => {
    let resolveAlpha
    listConflicts.mockReturnValueOnce(new Promise((resolve) => { resolveAlpha = resolve }))

    const wrapper = mount(ConflictsTab, { props: { profile: 'alpha' } })
    expect(wrapper.text()).toContain('Loading...')
    expect(wrapper.text()).not.toContain('No file conflicts')

    // Switch profile before alpha resolves; fail beta to ensure error state is shown cleanly.
    listConflicts.mockRejectedValueOnce(new Error('permission denied'))
    await wrapper.setProps({ profile: 'beta' })
    resolveAlpha({
      groups: [{ canonical_path: 'stale.txt', artifacts: [{ path: 'stale.txt.kasumiconflict_local', size: 4 }] }],
    })
    await flushPromises()
    expect(wrapper.text()).toContain('permission denied')
    expect(wrapper.text()).not.toContain('stale.txt')
    expect(wrapper.text()).not.toContain('No file conflicts')

    // Retry on beta and receive empty list -> renders empty state.
    listConflicts.mockResolvedValueOnce({ groups: [] })
    await wrapper.get('.k-workspace-scroll button').trigger('click')
    await flushPromises()
    expect(wrapper.text()).toContain('No file conflicts')

    // Stale artifact diff response must not overwrite newly selected artifact diff.
    let resolveArt1
    listConflicts.mockResolvedValueOnce({
      groups: [{
        canonical_path: 'doc.txt',
        artifacts: [
          { path: 'doc.txt.kasumiconflict_local', size: 4 },
          { path: 'doc.txt.kasumiconflict_remote', size: 4 },
        ],
      }],
    })
    fetchConflictDiff
      .mockReturnValueOnce(new Promise((resolve) => { resolveArt1 = resolve }))
      .mockResolvedValueOnce({
        canonical: { hex: '6e6577' },
        artifact: { hex: '72656d6f7465' },
      })
    await wrapper.setProps({ profile: 'alpha' })
    await flushPromises()

    await wrapper.get('select').setValue('doc.txt.kasumiconflict_remote')
    await flushPromises()
    resolveArt1({
      canonical: { hex: '6f6c64' },
      artifact: { hex: '7374616c65' },
    })
    await flushPromises()
    expect(wrapper.text()).toContain('remote')
    expect(wrapper.text()).not.toContain('stale')
    wrapper.unmount()
  })

  it('offers saved conflict copies when there are no active conflicts', async () => {
    const path = 'docs/.kasumi-conflict-recovery-0123456789abcdef0123456789abcdef/note.txt.kasumiconflict_local'
    listConflicts.mockResolvedValueOnce({ groups: [] })
    listConflictRecovery.mockResolvedValueOnce({ entries: [{ path, restore_path: 'docs/note.txt', directory: false, files: [] }] })
    applyConflictRecovery.mockResolvedValueOnce({ ok: true })
    const wrapper = mount(ConflictsTab, {
      props: { profile: 'alpha' },
      global: { stubs: { Teleport: true } },
    })
    await flushPromises()
    expect(wrapper.text()).toContain('No file conflicts')
    expect(listConflictRecovery).not.toHaveBeenCalled()
    await wrapper.get('[aria-expanded="false"]').trigger('click')
    await flushPromises()
    const download = new URL(wrapper.get('a').attributes('href'), 'http://localhost')
    expect(download.searchParams.get('path')).toBe(path)
    await wrapper.findAll('button').find((button) => button.text() === 'Restore copy').trigger('click')
    await wrapper.get('input[placeholder="note.txt"]').setValue('note-restored.txt')
    await wrapper.get('.k-modal button.k-btn--primary').trigger('click')
    await flushPromises()
    expect(applyConflictRecovery).toHaveBeenCalledWith('alpha', path, 'restore', 'note-restored.txt')
    expect(wrapper.text()).toContain('Conflict copy restored.')
    wrapper.unmount()
  })

  it('announces retained recovery directory in toast after resolving a conflict', async () => {
    const recovery = 'docs/.kasumi-conflict-recovery-0123456789abcdef0123456789abcdef'
    listConflicts
      .mockResolvedValueOnce({
        groups: [{
          canonical_path: 'docs/note.txt',
          artifacts: [{ path: 'docs/note.txt.kasumiconflict_local', size: 12 }],
        }],
      })
      .mockResolvedValueOnce({ groups: [] })
    fetchConflictDiff.mockResolvedValueOnce({
      canonical: { hex: '61' },
      artifact: { hex: '62' },
    })
    resolveConflict.mockResolvedValueOnce({
      canonical_path: 'docs/note.txt',
      recovery_directory: recovery,
    })

    const { toasts } = useToasts()
    toasts.value = []

    const wrapper = mount(ConflictsTab, { props: { profile: 'alpha' } })
    await flushPromises()
    const download = new URL(wrapper.get('a').attributes('href'), 'http://localhost')
    expect(download.pathname).toBe('/v1/conflicts/alpha/download')
    expect(download.searchParams.get('path')).toBe('docs/note.txt')
    expect(download.searchParams.get('artifact')).toBe('docs/note.txt.kasumiconflict_local')
    await wrapper.get('button.k-btn--primary').trigger('click')
    await flushPromises()

    expect(resolveConflict).toHaveBeenCalledWith('alpha', {
      path: 'docs/note.txt',
      choice: 'keep_canonical',
      artifact: undefined,
      dryRun: false,
    })
    expect(toasts.value.some((item) => item.message.includes(recovery))).toBe(true)
    wrapper.unmount()
  })
})
