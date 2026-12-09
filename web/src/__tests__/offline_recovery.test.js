import { flushPromises, mount } from '@vue/test-utils'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { ref } from 'vue'
import ProfileHub from '../pages/hub/ProfileHub.vue'
import SystemModal from '../widgets/system-dialog/SystemModal.vue'
import OfflineRecoveryModal from '../features/offline-recovery/OfflineRecoveryModal.vue'
import { startOfflineRecovery } from '../entities/inspection/remote.js'
import { fetchJob } from '../entities/job/maintenance.js'
import { fetchDiagnostics } from '../entities/profile/profiles.js'

vi.mock('vue-router', () => ({
  RouterLink: { template: '<a><slot /></a>' },
  useRouter: () => ({ push: vi.fn(), replace: vi.fn() }),
}))

vi.mock('../entities/profile/useProfiles.js', () => ({
  useProfiles: () => ({
    profiles: ref([]),
    loading: ref(false),
    loaded: ref(true),
    error: ref(''),
    daemonMap: ref(new Map()),
    refreshProfiles: vi.fn().mockResolvedValue([]),
  }),
}))

vi.mock('../entities/daemon/useDaemonStream.js', () => ({
  useDaemonStream: () => ({
    streamState: 'connected',
    jobs: [],
    profiles: [],
    daemon: {},
    stopDaemonStream: vi.fn(),
  }),
}))

vi.mock('../entities/inspection/remote.js', async (importOriginal) => {
  const actual = await importOriginal()
  return {
    ...actual,
    startOfflineRecovery: vi.fn(),
  }
})

vi.mock('../entities/profile/profiles.js', () => ({
  fetchDiagnostics: vi.fn().mockResolvedValue({
    overall_ok: true,
    os_name: 'Linux',
    app_data_free_bytes: 1024 * 1024,
    app_data_dir: '/tmp/kasumi',
    rclone: { found: true, version: 'v1.69.0', meets_minimum: true },
    profiles: [],
  }),
}))

vi.mock('../entities/job/maintenance.js', () => ({
  cancelJob: vi.fn(),
  fetchJob: vi.fn(),
}))

describe('OfflineRecoveryModal & SystemModal diagnostics entry', () => {
  beforeEach(() => {
    vi.clearAllMocks()
  })

  it('exposes offline recovery from SystemModal diagnostics and keeps ProfileHub clean', async () => {
    const hub = mount(ProfileHub, {
      global: {
        stubs: {
          SystemModal: true,
          PreviewChangesModal: true,
          CreateProfileWizardModal: true,
          UnlockModal: true,
          ServicePanel: true,
          HubTopbar: true,
        },
      },
    })

    expect(
      hub.findAll('button').filter((btn) => btn.text().includes('Offline recovery')).length
    ).toBe(0)

    const system = mount(SystemModal, {
      props: { open: true, initialTab: 'diagnostics' },
      global: {
        stubs: {
          Teleport: true,
          SystemDaemonTab: true,
          SystemLogsTab: true,
        },
      },
    })
    await flushPromises()
    expect(fetchDiagnostics).toHaveBeenCalledTimes(1)

    const recoveryBtns = system
      .findAll('button')
      .filter((btn) => btn.text().includes('Offline recovery'))
    expect(recoveryBtns.length).toBe(1)

    await recoveryBtns[0].trigger('click')
    await flushPromises()
    expect(system.emitted('close')).toBeTruthy()
    expect(system.findComponent(OfflineRecoveryModal).props('open')).toBe(true)
  })

  it('submits master key recovery job and renders recovered counts and issues', async () => {
    startOfflineRecovery.mockResolvedValueOnce({
      id: 42,
      state: 'running',
      operation: 'recovery',
    })
    fetchJob.mockResolvedValueOnce({
      id: 42,
      state: 'completed',
      operation: 'recovery',
      result: {
        dry_run: false,
        objects_scanned: 7,
        loose_files_recovered: 1,
        pack_members_recovered: 2,
        chunked_files_recovered: 1,
        duplicate_contents_deduplicated: 1,
        total_recovered_bytes: 2048,
        recovered_files: [
          {
            object_identifier: 'obj1',
            output_relative_path: 'doc.txt',
            size: 1024,
          },
        ],
        issues: [
          {
            object_identifier: 'anchor-bad',
            kind: 'incomplete_anchor',
            detail: 'missing 1 chunk',
            missing_chunks: 1,
          },
        ],
      },
    })

    const wrapper = mount(OfflineRecoveryModal, {
      props: { open: true },
      global: {
        stubs: {
          Teleport: true,
        },
      },
    })

    await wrapper.find('#offline-recovery-source').setValue('/vault/path')
    await wrapper.find('#offline-recovery-dst').setValue('/out/path')

    const keyModeBtn = wrapper
      .findAll('button')
      .find((btn) => btn.text().includes('master key'))
    await keyModeBtn.trigger('click')

    const inputs = wrapper.findAll('input[type="password"]')
    await inputs[0].setValue('0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef')

    await wrapper.find('form').trigger('submit')
    await flushPromises()

    expect(startOfflineRecovery).toHaveBeenCalledWith(
      expect.objectContaining({
        source: '/vault/path',
        dst: '/out/path',
        masterKeyHex: '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
        async: true,
      })
    )
    expect(wrapper.text()).toContain('4 file(s) restored')
    expect(wrapper.text()).toContain('missing 1 chunk')
    expect(wrapper.text()).toContain('doc.txt')
  })
})
